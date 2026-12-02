package queue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ferid333/Community-Website/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	rabbitmq "github.com/wagslane/go-rabbitmq"
)

type Publisher struct {
	publisher *rabbitmq.Publisher
	exchange  string
}

func NewPublisher(conn *rabbitmq.Conn, cfg config.Config) (*Publisher, error) {
	publisher, err := rabbitmq.NewPublisher(
		conn,
		rabbitmq.WithPublisherOptionsExchangeName(cfg.RabbitExchange),
		rabbitmq.WithPublisherOptionsExchangeKind("topic"),
		rabbitmq.WithPublisherOptionsExchangeDeclare,
		rabbitmq.WithPublisherOptionsExchangeDurable,
		rabbitmq.WithPublisherOptionsConfirm,
	)
	if err != nil {
		return nil, fmt.Errorf("create RabbitMQ publisher: %w", err)
	}

	return &Publisher{publisher: publisher, exchange: cfg.RabbitExchange}, nil
}

func (p *Publisher) Close() {
	p.publisher.Close()
}

func (p *Publisher) Publish(ctx context.Context, eventID, routingKey string, body []byte) error {
	confirmations, err := p.publisher.PublishWithDeferredConfirmWithContext(
		ctx,
		body,
		[]string{routingKey},
		rabbitmq.WithPublishOptionsExchange(p.exchange),
		rabbitmq.WithPublishOptionsContentType("application/json"),
		rabbitmq.WithPublishOptionsPersistentDelivery,
		rabbitmq.WithPublishOptionsMessageID(eventID),
		rabbitmq.WithPublishOptionsType(routingKey),
		rabbitmq.WithPublishOptionsTimestamp(time.Now().UTC()),
	)
	if err != nil {
		return fmt.Errorf("publish RabbitMQ message: %w", err)
	}
	if len(confirmations) != 1 || confirmations[0] == nil {
		return errors.New("RabbitMQ did not provide a publisher confirmation")
	}

	confirmed, err := confirmations[0].WaitContext(ctx)
	if err != nil {
		return fmt.Errorf("wait for RabbitMQ confirmation: %w", err)
	}
	if !confirmed {
		return errors.New("RabbitMQ rejected the message")
	}

	return nil
}

type Dispatcher struct {
	db        *pgxpool.Pool
	publisher *Publisher
	interval  time.Duration
}

func NewDispatcher(db *pgxpool.Pool, publisher *Publisher, interval time.Duration) *Dispatcher {
	return &Dispatcher{db: db, publisher: publisher, interval: interval}
}

func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()

	for {
		for d.dispatchOne(ctx) {
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *Dispatcher) dispatchOne(ctx context.Context) bool {
	tx, err := d.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id int64
	var eventID, routingKey string
	var payload []byte
	err = tx.QueryRow(ctx, `
		SELECT id, event_id, routing_key, payload
		FROM outbox_events
		WHERE published_at IS NULL AND available_at <= CURRENT_TIMESTAMP
		ORDER BY id
		FOR UPDATE SKIP LOCKED
		LIMIT 1`,
	).Scan(&id, &eventID, &routingKey, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		return false
	}

	publishCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = d.publisher.Publish(publishCtx, eventID, routingKey, payload)
	cancel()
	if err != nil {
		_, _ = tx.Exec(ctx, `
			UPDATE outbox_events
			SET attempts = attempts + 1,
				available_at = CURRENT_TIMESTAMP + INTERVAL '10 seconds',
				last_error = $2
			WHERE id = $1`, id, err.Error())
		_ = tx.Commit(ctx)
		return false
	}

	if _, err := tx.Exec(ctx, `
		UPDATE outbox_events
		SET published_at = CURRENT_TIMESTAMP, last_error = NULL
		WHERE id = $1`, id); err != nil {
		return false
	}

	return tx.Commit(ctx) == nil
}
