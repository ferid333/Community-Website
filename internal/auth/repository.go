package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/ferid333/Community-Website/internal/notification"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const resendCooldown = time.Minute
const resendWindow = time.Hour
const maxSendsPerWindow = 5

type Repository struct{ db *pgxpool.Pool }

func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{db: db} }

func (r *Repository) FindByIdentifier(ctx context.Context, identifier string) (User, error) {
	var user User
	err := r.db.QueryRow(ctx, `
		SELECT id, username, email, password_hash, full_name, birthdate, created_at, updated_at, email_verified_at
		FROM users WHERE email = LOWER($1) OR username = $1`, identifier,
	).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.FullName, &user.Birthdate, &user.CreatedAt, &user.UpdatedAt, &user.EmailVerifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	return user, err
}

func (r *Repository) StoreRefreshToken(ctx context.Context, userID int64, tokenHash []byte, expiresAt time.Time) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)`, userID, tokenHash, expiresAt)
	return err
}

func (r *Repository) RotateRefreshToken(ctx context.Context, userID int64, oldHash, newHash []byte, newExpiresAt time.Time) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	result, err := tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP
		WHERE user_id = $1 AND token_hash = $2 AND revoked_at IS NULL
			AND expires_at > CURRENT_TIMESTAMP`, userID, oldHash)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidRefreshToken
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)`, userID, newHash, newExpiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) StartPasswordReset(ctx context.Context, email string, codeHash []byte, expiresAt time.Time, event notification.PasswordResetRequested) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID int64
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&userID); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}

	now := time.Now().UTC()
	var lastSentAt, windowStartedAt time.Time
	var sendCount int
	err = tx.QueryRow(ctx, `
		SELECT last_sent_at, send_count, send_window_started_at
		FROM password_resets WHERE user_id = $1 FOR UPDATE`, userID,
	).Scan(&lastSentAt, &sendCount, &windowStartedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, err = tx.Exec(ctx, `
			INSERT INTO password_resets
				(user_id, code_hash, expires_at, last_sent_at, send_count, send_window_started_at)
			VALUES ($1, $2, $3, $4, 1, $4)`, userID, codeHash, expiresAt, now)
	case err != nil:
		return err
	default:
		if now.Sub(lastSentAt) < resendCooldown {
			return ErrVerificationRateLimited
		}
		if now.Sub(windowStartedAt) >= resendWindow {
			windowStartedAt, sendCount = now, 1
		} else {
			if sendCount >= maxSendsPerWindow {
				return ErrVerificationRateLimited
			}
			sendCount++
		}
		_, err = tx.Exec(ctx, `
			UPDATE password_resets SET code_hash = $2, expires_at = $3, attempts = 0,
				last_sent_at = $4, send_count = $5, send_window_started_at = $6
			WHERE user_id = $1`, userID, codeHash, expiresAt, now, sendCount, windowStartedAt)
	}
	if err != nil {
		return err
	}
	if err := insertPasswordResetOutboxEvent(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) ResetPassword(ctx context.Context, email string, suppliedHash []byte, passwordHash string) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID int64
	var storedHash []byte
	err = tx.QueryRow(ctx, `
		UPDATE password_resets AS reset
		SET attempts = attempts + 1
		FROM users
		WHERE users.id = reset.user_id AND users.email = $1
			AND reset.expires_at > CURRENT_TIMESTAMP AND reset.attempts < 5
		RETURNING users.id, reset.code_hash`, email).Scan(&userID, &storedHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidPasswordReset
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(storedHash, suppliedHash) != 1 {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrInvalidPasswordReset
	}

	if _, err := tx.Exec(ctx, `
		UPDATE users SET password_hash = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $1`, userID, passwordHash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM password_resets WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP
		WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) RevokeRefreshToken(ctx context.Context, userID int64, tokenHash []byte) error {
	result, err := r.db.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP
		WHERE user_id = $1 AND token_hash = $2 AND revoked_at IS NULL`, userID, tokenHash)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrInvalidRefreshToken
	}
	return nil
}

func (r *Repository) RevokeAllRefreshTokens(ctx context.Context, userID int64) error {
	_, err := r.db.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP
		WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

func (r *Repository) StartRegistration(ctx context.Context, email string, codeHash []byte, expiresAt time.Time, event notification.EmailVerificationRequested) error {
	return r.rotateVerification(ctx, email, codeHash, expiresAt, event, true)
}

func (r *Repository) ResendVerification(ctx context.Context, email string, codeHash []byte, expiresAt time.Time, event notification.EmailVerificationRequested) error {
	return r.rotateVerification(ctx, email, codeHash, expiresAt, event, false)
}

func (r *Repository) rotateVerification(ctx context.Context, email string, codeHash []byte, expiresAt time.Time, event notification.EmailVerificationRequested, create bool) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, email).Scan(&userExists); err != nil {
		return err
	}
	if userExists {
		return ErrUserExists
	}

	var lastSentAt, windowStartedAt time.Time
	var sendCount int
	var verifiedAt, registrationTokenExpiresAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT last_sent_at, send_count, send_window_started_at, verified_at, registration_token_expires_at
		FROM pending_registrations WHERE email = $1 FOR UPDATE`, email,
	).Scan(&lastSentAt, &sendCount, &windowStartedAt, &verifiedAt, &registrationTokenExpiresAt)

	now := time.Now().UTC()
	switch {
	case errors.Is(err, pgx.ErrNoRows) && !create:
		return nil
	case errors.Is(err, pgx.ErrNoRows):
		_, err = tx.Exec(ctx, `
			INSERT INTO pending_registrations
				(email, verification_code_hash, verification_expires_at, last_sent_at, send_count, send_window_started_at)
			VALUES ($1, $2, $3, $4, 1, $4)`, email, codeHash, expiresAt, now)
	case err != nil:
		return err
	default:
		if verifiedAt != nil && registrationTokenExpiresAt != nil && now.Before(*registrationTokenExpiresAt) {
			return tx.Commit(ctx)
		}
		if now.Sub(lastSentAt) < resendCooldown {
			return ErrVerificationRateLimited
		}
		if now.Sub(windowStartedAt) >= resendWindow {
			windowStartedAt, sendCount = now, 1
		} else {
			if sendCount >= maxSendsPerWindow {
				return ErrVerificationRateLimited
			}
			sendCount++
		}
		_, err = tx.Exec(ctx, `
			UPDATE pending_registrations
			SET verification_code_hash = $2, verification_expires_at = $3,
				verification_attempts = 0, verified_at = NULL,
				registration_token_hash = NULL, registration_token_expires_at = NULL,
				last_sent_at = $4, send_count = $5, send_window_started_at = $6,
				updated_at = $4
			WHERE email = $1`, email, codeHash, expiresAt, now, sendCount, windowStartedAt)
	}
	if err != nil {
		return err
	}
	if err := insertOutboxEvent(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) VerifyRegistration(ctx context.Context, email string, suppliedCodeHash, tokenHash []byte, tokenExpiresAt time.Time) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var storedHash []byte
	err = tx.QueryRow(ctx, `
		UPDATE pending_registrations
		SET verification_attempts = verification_attempts + 1, updated_at = CURRENT_TIMESTAMP
		WHERE email = $1 AND verification_expires_at > CURRENT_TIMESTAMP
			AND verification_attempts < 5 AND verified_at IS NULL
		RETURNING verification_code_hash`, email).Scan(&storedHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidVerification
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(storedHash, suppliedCodeHash) != 1 {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrInvalidVerification
	}

	_, err = tx.Exec(ctx, `
		UPDATE pending_registrations
		SET verified_at = CURRENT_TIMESTAMP, registration_token_hash = $2,
			registration_token_expires_at = $3, updated_at = CURRENT_TIMESTAMP
		WHERE email = $1`, email, tokenHash, tokenExpiresAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) CompleteRegistration(ctx context.Context, tokenHash []byte, user User) (User, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var verifiedAt time.Time
	err = tx.QueryRow(ctx, `
		SELECT email, verified_at FROM pending_registrations
		WHERE registration_token_hash = $1 AND registration_token_expires_at > CURRENT_TIMESTAMP
			AND verified_at IS NOT NULL
		FOR UPDATE`, tokenHash).Scan(&user.Email, &verifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrInvalidRegistrationToken
	}
	if err != nil {
		return User{}, err
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO users (username, email, password_hash, birthdate, full_name, email_verified_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, username, email, full_name, birthdate, created_at, updated_at, email_verified_at`,
		user.Username, user.Email, user.PasswordHash, user.Birthdate, user.FullName, verifiedAt,
	).Scan(&user.ID, &user.Username, &user.Email, &user.FullName, &user.Birthdate, &user.CreatedAt, &user.UpdatedAt, &user.EmailVerifiedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrUserExists
		}
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM pending_registrations WHERE email = $1`, user.Email); err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return user, nil
}

func insertOutboxEvent(ctx context.Context, tx pgx.Tx, event notification.EmailVerificationRequested) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events (event_id, routing_key, payload) VALUES ($1, $2, $3)`,
		event.EventID, notification.EmailVerificationRoutingKey, payload)
	return err
}

func insertPasswordResetOutboxEvent(ctx context.Context, tx pgx.Tx, event notification.PasswordResetRequested) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events (event_id, routing_key, payload) VALUES ($1, $2, $3)`,
		event.EventID, notification.PasswordResetRoutingKey, payload)
	return err
}
