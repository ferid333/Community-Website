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

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{
		db: db,
	}
}

func (r *Repository) FindByIdentifier(ctx context.Context, identifier string) (User, error) {
	var user User
	err := r.db.QueryRow(ctx, `
		SELECT id, username, email, password_hash, full_name, birthdate, created_at, updated_at, email_verified_at
		FROM users
		WHERE email = LOWER($1) OR username = $1`,
		identifier,
	).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.FullName,
		&user.Birthdate,
		&user.CreatedAt,
		&user.UpdatedAt,
		&user.EmailVerifiedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrInvalidCredentials
		}

		return User{}, err
	}

	return user, nil
}

func (r *Repository) CreatePendingVerification(ctx context.Context, user User, codeHash []byte, expiresAt time.Time, event notification.EmailVerificationRequested) (User, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		INSERT INTO users (username, email, password_hash, birthdate, full_name)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, username, email, full_name, birthdate, created_at, updated_at, email_verified_at`,
		user.Username,
		user.Email,
		user.PasswordHash,
		user.Birthdate,
		user.FullName,
	).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.FullName,
		&user.Birthdate,
		&user.CreatedAt,
		&user.UpdatedAt,
		&user.EmailVerifiedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrUserExists
		}

		return User{}, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO email_verifications (user_id, code_hash, expires_at)
		VALUES ($1, $2, $3)`, user.ID, codeHash, expiresAt); err != nil {
		return User{}, err
	}

	event.UserID = user.ID
	payload, err := json.Marshal(event)
	if err != nil {
		return User{}, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (event_id, routing_key, payload)
		VALUES ($1, $2, $3)`, event.EventID, notification.EmailVerificationRoutingKey, payload); err != nil {
		return User{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}

	return user, nil
}

func (r *Repository) ConfirmEmail(ctx context.Context, email string, suppliedHash []byte) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID int64
	var storedHash []byte
	err = tx.QueryRow(ctx, `
		UPDATE email_verifications AS verification
		SET attempts = attempts + 1
		FROM users
		WHERE users.id = verification.user_id
			AND users.email = $1
			AND users.email_verified_at IS NULL
			AND verification.expires_at > CURRENT_TIMESTAMP
			AND verification.attempts < 5
		RETURNING users.id, verification.code_hash`, email).Scan(&userID, &storedHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidVerification
	}
	if err != nil {
		return err
	}

	if subtle.ConstantTimeCompare(storedHash, suppliedHash) != 1 {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrInvalidVerification
	}

	if _, err := tx.Exec(ctx, `
		UPDATE users SET email_verified_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
		WHERE id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM email_verifications WHERE user_id = $1`, userID); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
