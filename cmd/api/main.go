package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/ferid333/Community-Website/internal/app"
	"github.com/ferid333/Community-Website/internal/config"
	"github.com/ferid333/Community-Website/internal/database"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}

	connectionCtx, cancelConnection := context.WithTimeout(
		context.Background(),
		time.Duration(cfg.ContextTimeout)*time.Second,
	)
	defer cancelConnection()

	db, err := database.ConnectPostgres(connectionCtx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	log.Println("connected to PostgreSQL")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	application := app.New(cfg, db)
	log.Printf("API listening on %s", cfg.ServerAddress)

	if err := application.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
