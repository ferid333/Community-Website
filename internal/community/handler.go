package community

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/ferid333/Community-Website/internal/auth"
	"github.com/go-chi/chi/v5"
)

func Handler(service *CommunityService, middleware *auth.Middleware) http.Handler {

	r := chi.NewRouter()

	r.With(middleware.Authenticate).Post("/", createCommunity(service))
	r.With(middleware.Authenticate).Delete("/{communityID}", deleteCommunity(service))

	r.With(middleware.Authenticate).Post("/{communityID}/join", joinCommunity(service))
	return r
}

func createCommunity(service *CommunityService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ownerID, ok := auth.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		var request CreateCommunityRequest
		if !decodeJSON(w, r, &request) {
			return
		}

		created, err := service.Create(r.Context(), ownerID, request)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidCommunity):
				writeError(w, http.StatusUnprocessableEntity, err.Error())
			case errors.Is(err, ErrCommunityExists):
				writeError(w, http.StatusConflict, "community name or slug already exists")
			default:
				writeError(w, http.StatusInternalServerError, "could not create community")
			}
			return
		}

		writeJSON(w, http.StatusCreated, created)
	}
}

func deleteCommunity(service *CommunityService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ownerID, ok := auth.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		communityID, err := strconv.ParseInt(chi.URLParam(r, "communityID"), 10, 64)
		if err != nil || communityID <= 0 {
			writeError(w, http.StatusBadRequest, "community id must be a positive integer")
			return
		}

		if err := service.Delete(r.Context(), ownerID, communityID); err != nil {
			switch {
			case errors.Is(err, ErrCommunityNotFound):
				writeError(w, http.StatusNotFound, "community not found")
			case errors.Is(err, ErrCommunityForbidden):
				writeError(w, http.StatusForbidden, "only the owner can delete the community")
			case errors.Is(err, ErrInvalidCommunity):
				writeError(w, http.StatusBadRequest, "invalid community")
			default:
				writeError(w, http.StatusInternalServerError, "could not delete community")
			}
			return
		}

		w.WriteHeader(http.StatusNoContent)
	}
}

func joinCommunity(service *CommunityService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := auth.UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		communityID, err := strconv.ParseInt(chi.URLParam(r, "communityID"), 10, 64)
		if err != nil || communityID <= 0 {
			writeError(w, http.StatusBadRequest, "community id must be a positive integer")
			return
		}
		membership, err := service.Join(r.Context(), userID, communityID)
		if err != nil {
			switch {
			case errors.Is(err, ErrCommunityNotFound):
				writeError(w, http.StatusNotFound, "community not found")
			case errors.Is(err, ErrMembershipExists):
				writeError(w, http.StatusConflict, "you are already a member of this community")
			case errors.Is(err, ErrJoinRequestPending):
				writeError(w, http.StatusConflict, "your join request is already pending")
			default:
				writeError(w, http.StatusInternalServerError, "could not join community")
			}
			return
		}

		status := http.StatusCreated
		if membership.Status == MemberStatusPending {
			status = http.StatusAccepted
		}
		writeJSON(w, status, membership)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain one JSON object")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
