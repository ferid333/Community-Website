package router

import (
	"net/http"
	"time"

	"github.com/ferid333/Community-Website/internal/auth"
	"github.com/ferid333/Community-Website/internal/config"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func New(cfg config.Config, db *pgxpool.Pool) http.Handler {
	r := chi.NewRouter()
	repository := auth.NewRepository(db)
	service := auth.NewService(repository, auth.TokenConfig{
		AccessSecret:  cfg.AccessTokenSecret,
		RefreshSecret: cfg.RefreshTokenSecret,
		AccessExpiry:  time.Duration(cfg.AccessTokenExpiryHour) * time.Hour,
		RefreshExpiry: time.Duration(cfg.RefreshTokenExpiryHour) * time.Hour,
	}, auth.VerificationConfig{
		Secret: cfg.EmailVerificationSecret,
		Expiry: cfg.EmailVerificationExpiry,
	})

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	r.Mount("/auth", auth.Handler(service))

	return r
}
