package community

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

var (
	ErrInvalidCommunity   = errors.New("invalid community")
	ErrCommunityExists    = errors.New("community name or slug already exists")
	ErrCommunityNotFound  = errors.New("community not found")
	ErrCommunityForbidden = errors.New("only the owner can delete the community")
	ErrMembershipExists   = errors.New("user is already a community member")
	ErrJoinRequestPending = errors.New("community join request is already pending")
)

var validSlug = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type communityStore interface {
	CreateCommunity(ctx context.Context, community Community) (Community, error)
	CreateMembership(ctx context.Context, membership Membership) (Membership, bool, error)
	CommunityOwnerIDForUpdate(ctx context.Context, communityID int64) (int64, error)
	CommunityVisibilityForShare(ctx context.Context, communityID int64) (string, error)
	MembershipStatus(ctx context.Context, communityID, userID int64) (string, error)
	DeleteCommunity(ctx context.Context, communityID int64) error
}

type communityRepository interface {
	communityStore
	WithinTransaction(ctx context.Context, operation func(communityStore) error) error
}

type CommunityService struct {
	repository communityRepository
}

func NewService(repository communityRepository) *CommunityService {
	return &CommunityService{repository: repository}
}

func (s *CommunityService) Create(ctx context.Context, ownerID int64, request CreateCommunityRequest) (Community, error) {
	request.Name = strings.TrimSpace(request.Name)
	request.Slug = strings.ToLower(strings.TrimSpace(request.Slug))
	request.Description = strings.TrimSpace(request.Description)
	request.Visibility = strings.ToLower(strings.TrimSpace(request.Visibility))
	request.PostPolicy = strings.ToLower(strings.TrimSpace(request.PostPolicy))

	if ownerID <= 0 {
		return Community{}, ErrInvalidCommunity
	}
	if len(request.Name) < 3 || len(request.Name) > 100 {
		return Community{}, errors.Join(ErrInvalidCommunity, errors.New("name must contain 3 to 100 characters"))
	}
	if len(request.Slug) < 3 || len(request.Slug) > 100 || !validSlug.MatchString(request.Slug) {
		return Community{}, errors.Join(ErrInvalidCommunity, errors.New("slug must contain lowercase letters, numbers, and single hyphens"))
	}
	if len(request.Description) > 2000 {
		return Community{}, errors.Join(ErrInvalidCommunity, errors.New("description cannot exceed 2000 characters"))
	}
	if request.Visibility != VisibilityPublic && request.Visibility != VisibilityPrivate {
		return Community{}, errors.Join(ErrInvalidCommunity, errors.New("visibility must be public or private"))
	}
	if request.PostPolicy != PostPolicyImmediate && request.PostPolicy != PostPolicyApproval {
		return Community{}, errors.Join(ErrInvalidCommunity, errors.New("post_policy must be immediate or approval"))
	}

	community := Community{
		OwnerID: ownerID, Name: request.Name, Slug: request.Slug,
		Description: request.Description, Visibility: request.Visibility, PostPolicy: request.PostPolicy,
	}
	var created Community
	err := s.repository.WithinTransaction(ctx, func(store communityStore) error {
		var err error
		created, err = store.CreateCommunity(ctx, community)
		if err != nil {
			return err
		}
		_, _, err = store.CreateMembership(ctx, Membership{
			CommunityID: created.ID,
			UserID:      ownerID,
			Role:        MemberRoleOwner,
			Status:      MemberStatusActive,
		})
		return err
	})
	if err != nil {
		return Community{}, err
	}
	return created, nil
}

func (s *CommunityService) Delete(ctx context.Context, ownerID, communityID int64) error {
	if ownerID <= 0 || communityID <= 0 {
		return ErrInvalidCommunity
	}

	return s.repository.WithinTransaction(ctx, func(store communityStore) error {
		queriedOwnerID, err := store.CommunityOwnerIDForUpdate(ctx, communityID)
		if err != nil {
			return err
		}
		if ownerID != queriedOwnerID {
			return ErrCommunityForbidden
		}
		return store.DeleteCommunity(ctx, communityID)
	})
}

func (s *CommunityService) Join(ctx context.Context, userID, communityID int64) (Membership, error) {
	if userID <= 0 || communityID <= 0 {
		return Membership{}, ErrInvalidCommunity
	}

	var membership Membership
	err := s.repository.WithinTransaction(ctx, func(store communityStore) error {
		visibility, err := store.CommunityVisibilityForShare(ctx, communityID)
		if err != nil {
			return err
		}

		status := MemberStatusPending
		if visibility == VisibilityPublic {
			status = MemberStatusActive
		}

		var created bool
		membership, created, err = store.CreateMembership(ctx, Membership{
			CommunityID: communityID,
			UserID:      userID,
			Role:        MemberRoleMember,
			Status:      status,
		})
		if err != nil {
			return err
		}
		if created {
			return nil
		}

		existingStatus, err := store.MembershipStatus(ctx, communityID, userID)
		if err != nil {
			return err
		}
		if existingStatus == MemberStatusPending {
			return ErrJoinRequestPending
		}
		return ErrMembershipExists
	})
	if err != nil {
		return Membership{}, err
	}
	return membership, nil
}
