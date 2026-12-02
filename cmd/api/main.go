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
	"github.com/ferid333/Community-Website/internal/notification/email"
	"github.com/ferid333/Community-Website/internal/notification/queue"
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

	rabbitConnection, err := queue.ConnectRabbitMQ(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = rabbitConnection.Close() }()
	if err := queue.EnsureNotificationTopology(rabbitConnection, cfg); err != nil {
		log.Fatal(err)
	}

	publisher, err := queue.NewPublisher(rabbitConnection, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer publisher.Close()

	emailSender := email.NewResendSender(cfg.ResendAPIKey, cfg.ResendFrom)
	emailConsumer, err := queue.NewEmailConsumer(rabbitConnection, cfg, emailSender)
	if err != nil {
		log.Fatal(err)
	}
	defer emailConsumer.Close()
	log.Println("connected to RabbitMQ")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dispatcher := queue.NewDispatcher(db, publisher, cfg.OutboxPollInterval)
	go dispatcher.Run(ctx)

	application := app.New(cfg, db)
	log.Printf("API listening on %s", cfg.ServerAddress)

	if err := application.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
