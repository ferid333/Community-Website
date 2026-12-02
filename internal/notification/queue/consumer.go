package queue

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/ferid333/Community-Website/internal/config"
	"github.com/ferid333/Community-Website/internal/notification"
	"github.com/resend/resend-go/v4"
	rabbitmq "github.com/wagslane/go-rabbitmq"
)

type verificationSender interface {
	SendVerification(ctx context.Context, event notification.EmailVerificationRequested) error
}

func NewEmailConsumer(conn *rabbitmq.Conn, cfg config.Config, sender verificationSender) (*rabbitmq.Consumer, error) {
	consumer, err := rabbitmq.NewConsumer(
		conn,
		cfg.RabbitNotificationQueue,
		rabbitmq.WithConsumerOptionsQueueDurable,
		rabbitmq.WithConsumerOptionsQueueQuorum,
		rabbitmq.WithConsumerOptionsExchangeName(cfg.RabbitExchange),
		rabbitmq.WithConsumerOptionsExchangeKind("topic"),
		rabbitmq.WithConsumerOptionsExchangeDeclare,
		rabbitmq.WithConsumerOptionsExchangeDurable,
		rabbitmq.WithConsumerOptionsRoutingKey(notification.EmailVerificationRoutingKey),
	)
	if err != nil {
		return nil, err
	}

	go func() {
		if err := consumer.Run(emailHandler(sender)); err != nil {
			log.Printf("RabbitMQ email consumer stopped: %v", err)
		}
	}()

	return consumer, nil
}

func emailHandler(sender verificationSender) rabbitmq.Handler {
	return func(delivery rabbitmq.Delivery) rabbitmq.Action {
		var event notification.EmailVerificationRequested
		if err := json.Unmarshal(delivery.Body, &event); err != nil {
			log.Printf("discarding invalid email event: %v", err)
			return rabbitmq.NackDiscard
		}
		if event.EventID == "" || event.Email == "" || event.Code == "" {
			log.Printf("discarding incomplete email event %q", event.EventID)
			return rabbitmq.NackDiscard
		}
		if time.Now().UTC().After(event.ExpiresAt) {
			log.Printf("discarding expired email event %q", event.EventID)
			return rabbitmq.Ack
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := sender.SendVerification(ctx, event)
		cancel()
		if err == nil {
			return rabbitmq.Ack
		}

		var resendErr *resend.ResendError
		if errors.As(err, &resendErr) && resendErr.StatusCode >= http.StatusBadRequest && resendErr.StatusCode < http.StatusInternalServerError && resendErr.StatusCode != http.StatusTooManyRequests {
			log.Printf("discarding permanently rejected email event %q: %v", event.EventID, err)
			return rabbitmq.NackDiscard
		}

		log.Printf("requeueing email event %q: %v", event.EventID, err)
		return rabbitmq.NackRequeue
	}
}
