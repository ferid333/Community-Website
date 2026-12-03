package queue

import (
	"fmt"
	"net"
	"net/url"

	"github.com/ferid333/Community-Website/internal/config"
	"github.com/ferid333/Community-Website/internal/notification"
	"github.com/wagslane/go-rabbitmq"
)

func ConnectRabbitMQ(cfg config.Config) (*rabbitmq.Conn, error) {
	rabbitURL := &url.URL{
		Scheme: cfg.RabbitScheme,
		User:   url.UserPassword(cfg.RabbitUser, cfg.RabbitPass),
		Host:   net.JoinHostPort(cfg.RabbitHost, cfg.RabbitPort),
		Path:   "/" + cfg.RabbitVHost,
	}

	conn, err := rabbitmq.NewConn(
		rabbitURL.String(),
		rabbitmq.WithConnectionOptionsBaseReconnectInterval(cfg.RabbitReconnectInterval),
	)
	if err != nil {
		return nil, fmt.Errorf("connect to RabbitMQ: %w", err)
	}

	return conn, nil
}

func EnsureNotificationTopology(conn *rabbitmq.Conn, cfg config.Config) error {
	declarer, err := rabbitmq.NewConsumer(
		conn,
		cfg.RabbitNotificationQueue,
		rabbitmq.WithConsumerOptionsQueueDurable,
		rabbitmq.WithConsumerOptionsQueueQuorum,
		rabbitmq.WithConsumerOptionsExchangeName(cfg.RabbitExchange),
		rabbitmq.WithConsumerOptionsExchangeKind("topic"),
		rabbitmq.WithConsumerOptionsExchangeDeclare,
		rabbitmq.WithConsumerOptionsExchangeDurable,
		rabbitmq.WithConsumerOptionsRoutingKey(notification.EmailVerificationRoutingKey),
		rabbitmq.WithConsumerOptionsRoutingKey(notification.PasswordResetRoutingKey),
	)
	if err != nil {
		return fmt.Errorf("declare RabbitMQ notification topology: %w", err)
	}

	declarer.Close()
	return nil
}
