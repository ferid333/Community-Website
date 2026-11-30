package auth

import (
	"context"
	"errors"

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
		SELECT id, username, email, password_hash, full_name, birthdate, created_at, updated_at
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
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrInvalidCredentials
		}

		return User{}, err
	}

	return user, nil
}

func (r *Repository) Create(ctx context.Context, user User) (User, error) {
	err := r.db.QueryRow(ctx, `
		INSERT INTO users (username, email, password_hash, birthdate, full_name)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, username, email, full_name, birthdate, created_at, updated_at`,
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
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrUserExists
		}

		return User{}, err
	}

	return user, nil
}
