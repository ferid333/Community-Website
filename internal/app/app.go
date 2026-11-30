package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ferid333/Community-Website/internal/config"
	"github.com/ferid333/Community-Website/internal/router"
	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	server          *http.Server
	database        *pgxpool.Pool
	shutdownTimeout time.Duration
}

func New(cfg config.Config, database *pgxpool.Pool) *App {
	return &App{
		server: &http.Server{
			Addr:              cfg.ServerAddress,
			Handler:           router.New(cfg, database),
			ReadHeaderTimeout: 5 * time.Second,
		},
		database:        database,
		shutdownTimeout: time.Duration(cfg.ContextTimeout) * time.Second,
	}
}

func (a *App) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- a.server.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), a.shutdownTimeout)
		defer cancel()

		if err := a.server.Shutdown(shutdownCtx); err != nil {
			return err
		}

		return nil
	}
}
