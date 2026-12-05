package community

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type database interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type Repository struct {
	pool *pgxpool.Pool
	db   database
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{pool: db, db: db}
}

func (r *Repository) WithinTransaction(ctx context.Context, operation func(communityStore) error) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	transactionRepository := &Repository{pool: r.pool, db: tx}
	if err := operation(transactionRepository); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) CreateCommunity(ctx context.Context, community Community) (Community, error) {
	err := r.db.QueryRow(ctx, `
		INSERT INTO communities (owner_id, name, slug, description, visibility, post_policy)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, owner_id, name, slug, description, visibility, post_policy, created_at, updated_at`,
		community.OwnerID, community.Name, community.Slug, community.Description,
		community.Visibility, community.PostPolicy,
	).Scan(
		&community.ID, &community.OwnerID, &community.Name, &community.Slug,
		&community.Description, &community.Visibility, &community.PostPolicy,
		&community.CreatedAt, &community.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Community{}, ErrCommunityExists
		}
		return Community{}, err
	}
	return community, nil
}

func (r *Repository) CreateMembership(ctx context.Context, membership Membership) (Membership, bool, error) {
	err := r.db.QueryRow(ctx, `
		INSERT INTO community_members (community_id, user_id, role, status)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (community_id, user_id) DO NOTHING
		RETURNING community_id, user_id, role, status, joined_at`,
		membership.CommunityID, membership.UserID, membership.Role, membership.Status,
	).Scan(
		&membership.CommunityID, &membership.UserID, &membership.Role,
		&membership.Status, &membership.JoinedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, false, nil
	}
	if err != nil {
		return Membership{}, false, err
	}
	return membership, true, nil
}

func (r *Repository) CommunityOwnerIDForUpdate(ctx context.Context, communityID int64) (int64, error) {
	var ownerID int64
	err := r.db.QueryRow(ctx, `
		SELECT owner_id FROM communities WHERE id = $1 FOR UPDATE`, communityID,
	).Scan(&ownerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrCommunityNotFound
	}
	return ownerID, err
}

func (r *Repository) CommunityVisibilityForShare(ctx context.Context, communityID int64) (string, error) {
	var visibility string
	err := r.db.QueryRow(ctx, `
		SELECT visibility FROM communities WHERE id = $1 FOR SHARE`, communityID,
	).Scan(&visibility)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrCommunityNotFound
	}
	return visibility, err
}

func (r *Repository) MembershipStatus(ctx context.Context, communityID, userID int64) (string, error) {
	var status string
	err := r.db.QueryRow(ctx, `
		SELECT status FROM community_members
		WHERE community_id = $1 AND user_id = $2`, communityID, userID,
	).Scan(&status)
	return status, err
}

func (r *Repository) DeleteCommunity(ctx context.Context, communityID int64) error {
	_, err := r.db.Exec(ctx, `DELETE FROM communities WHERE id = $1`, communityID)
	return err
}
