package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func Handler(service *Service) http.Handler {
	r := chi.NewRouter()
	r.Post("/register", register(service))
	r.Post("/login", login(service))
	r.Post("/confirm-email", confirmEmail(service))
	return r
}

func login(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request UserLoginRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			writeError(w, http.StatusBadRequest, "request body must contain one JSON object")
			return
		}

		response, err := service.Login(r.Context(), request)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidCredentials):
				writeError(w, http.StatusUnauthorized, "invalid username, email, or password")
				return
			case errors.Is(err, ErrEmailNotVerified):
				writeError(w, http.StatusForbidden, "email is not verified")
				return
			}

			writeError(w, http.StatusInternalServerError, "could not log in")
			return
		}

		writeJSON(w, http.StatusOK, response)
	}
}

func confirmEmail(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request ConfirmEmailRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			writeError(w, http.StatusBadRequest, "request body must contain one JSON object")
			return
		}

		if err := service.ConfirmEmail(r.Context(), request); err != nil {
			if errors.Is(err, ErrInvalidVerification) {
				writeError(w, http.StatusUnprocessableEntity, "invalid or expired verification code")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not confirm email")
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{"message": "email confirmed"})
	}
}

func register(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request UserRegisterRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			writeError(w, http.StatusBadRequest, "request body must contain one JSON object")
			return
		}

		user, err := service.Register(r.Context(), request)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidRegistration):
				writeError(w, http.StatusUnprocessableEntity, err.Error())
				return
			case errors.Is(err, ErrUserExists):
				writeError(w, http.StatusConflict, "username or email already exists")
				return
			}

			writeError(w, http.StatusInternalServerError, "could not register user")
			return
		}

		writeJSON(w, http.StatusCreated, user)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
