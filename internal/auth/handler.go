package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func Handler(service *Service, middleware *Middleware) http.Handler {
	r := chi.NewRouter()
	r.Post("/registration/start", startRegistration(service))
	r.Post("/registration/verify", verifyRegistration(service))
	r.Post("/registration/resend-email", resendVerification(service))
	r.Post("/register", register(service))
	r.Post("/login", login(service))
	r.Post("/refresh", refresh(service))
	r.Post("/forgot-password", forgotPassword(service))
	r.Post("/reset-password", resetPassword(service))
	r.Post("/logout", logout(service))
	r.With(middleware.Authenticate).Post("/logout-all", logoutAll(service))
	return r
}

func refresh(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request RefreshTokenRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		response, err := service.Refresh(r.Context(), request)
		if err != nil {
			if errors.Is(err, ErrInvalidRefreshToken) {
				writeError(w, http.StatusUnauthorized, "invalid or expired refresh token")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not refresh token")
			return
		}
		writeJSON(w, http.StatusOK, response)
	}
}

func forgotPassword(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request ForgotPasswordRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := service.ForgotPassword(r.Context(), request); err != nil {
			writeError(w, http.StatusInternalServerError, "could not request password reset")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{
			"message": "if an account exists, a password reset code will be sent",
		})
	}
}

func resetPassword(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request ResetPasswordRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := service.ResetPassword(r.Context(), request); err != nil {
			if errors.Is(err, ErrInvalidPasswordReset) {
				writeError(w, http.StatusUnprocessableEntity, "invalid or expired password reset code")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not reset password")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "password reset successfully"})
	}
}

func startRegistration(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request RegistrationEmailRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := service.StartRegistration(r.Context(), request); err != nil {
			switch {
			case errors.Is(err, ErrInvalidRegistration):
				writeError(w, http.StatusUnprocessableEntity, err.Error())
			case errors.Is(err, ErrUserExists):
				writeError(w, http.StatusConflict, "an account with this email already exists")
			case errors.Is(err, ErrVerificationRateLimited):
				w.Header().Set("Retry-After", "60")
				writeError(w, http.StatusTooManyRequests, "please wait before requesting another code")
			default:
				writeError(w, http.StatusInternalServerError, "could not start registration")
			}
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "verification code sent"})
	}
}

func verifyRegistration(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request VerifyRegistrationRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		response, err := service.VerifyRegistration(r.Context(), request)
		if err != nil {
			if errors.Is(err, ErrInvalidVerification) {
				writeError(w, http.StatusUnprocessableEntity, "invalid or expired verification code")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify registration")
			return
		}
		writeJSON(w, http.StatusOK, response)
	}
}

func resendVerification(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request RegistrationEmailRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := service.ResendVerification(r.Context(), request); err != nil {
			writeError(w, http.StatusInternalServerError, "could not request verification email")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{
			"message": "if a pending registration exists, a verification code will be sent",
		})
	}
}

func register(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request UserRegisterRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		user, err := service.Register(r.Context(), request)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidRegistration):
				writeError(w, http.StatusUnprocessableEntity, err.Error())
			case errors.Is(err, ErrInvalidRegistrationToken):
				writeError(w, http.StatusUnauthorized, "invalid or expired registration token")
			case errors.Is(err, ErrUserExists):
				writeError(w, http.StatusConflict, "username or email already exists")
			default:
				writeError(w, http.StatusInternalServerError, "could not register user")
			}
			return
		}
		writeJSON(w, http.StatusCreated, user)
	}
}

func login(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request UserLoginRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		response, err := service.Login(r.Context(), request)
		if err != nil {
			if errors.Is(err, ErrInvalidCredentials) {
				writeError(w, http.StatusUnauthorized, "invalid username, email, or password")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not log in")
			return
		}
		writeJSON(w, http.StatusOK, response)
	}
}

func logout(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request RefreshTokenRequest
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := service.Logout(r.Context(), request); err != nil {
			if errors.Is(err, ErrInvalidRefreshToken) {
				writeError(w, http.StatusUnauthorized, "invalid or expired refresh token")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not log out")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func logoutAll(service *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := UserIDFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if err := service.LogoutAll(r.Context(), userID); err != nil {
			writeError(w, http.StatusInternalServerError, "could not log out from all sessions")
			return
		}
		w.WriteHeader(http.StatusNoContent)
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
