package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	AppEnv                  string
	ServerAddress           string
	ContextTimeout          int
	DBHost                  string
	DBPort                  string
	DBUser                  string
	DBPass                  string
	DBName                  string
	DBSSLMode               string
	DBMaxConns              int
	DBMinConns              int
	DBMaxConnLifetime       time.Duration
	DBMaxConnIdleTime       time.Duration
	DBHealthCheckPeriod     time.Duration
	AccessTokenExpiryHour   int
	RefreshTokenExpiryHour  int
	AccessTokenSecret       string
	RefreshTokenSecret      string
	RabbitUser              string
	RabbitPass              string
	RabbitHost              string
	RabbitPort              string
	RabbitVHost             string
	RabbitScheme            string
	RabbitExchange          string
	RabbitNotificationQueue string
	RabbitReconnectInterval time.Duration
	OutboxPollInterval      time.Duration
	EmailVerificationExpiry time.Duration
	RegistrationTokenExpiry time.Duration
	EmailVerificationSecret string
	ResendAPIKey            string
	ResendFrom              string
}

func Load() (Config, error) {
	contextTimeout, err := integer("CONTEXT_TIMEOUT", 10)
	if err != nil {
		return Config{}, err
	}

	accessExpiry, err := integer("ACCESS_TOKEN_EXPIRY_HOUR", 1)
	if err != nil {
		return Config{}, err
	}

	refreshExpiry, err := integer("REFRESH_TOKEN_EXPIRY_HOUR", 168)
	if err != nil {
		return Config{}, err
	}

	dbMaxConns, err := integer("DB_MAX_CONNS", 10)
	if err != nil {
		return Config{}, err
	}

	dbMinConns, err := integer("DB_MIN_CONNS", 2)
	if err != nil {
		return Config{}, err
	}

	dbMaxConnLifetime, err := duration("DB_MAX_CONN_LIFETIME", time.Hour)
	if err != nil {
		return Config{}, err
	}

	dbMaxConnIdleTime, err := duration("DB_MAX_CONN_IDLE_TIME", 30*time.Minute)
	if err != nil {
		return Config{}, err
	}

	dbHealthCheckPeriod, err := duration("DB_HEALTH_CHECK_PERIOD", time.Minute)
	if err != nil {
		return Config{}, err
	}

	rabbitReconnectInterval, err := duration("RABBIT_RECONNECT_INTERVAL", 5*time.Second)
	if err != nil {
		return Config{}, err
	}

	outboxPollInterval, err := duration("OUTBOX_POLL_INTERVAL", time.Second)
	if err != nil {
		return Config{}, err
	}

	emailVerificationExpiry, err := duration("EMAIL_VERIFICATION_EXPIRY", 15*time.Minute)
	if err != nil {
		return Config{}, err
	}

	registrationTokenExpiry, err := duration("REGISTRATION_TOKEN_EXPIRY", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		AppEnv:                  value("APP_ENV", "development"),
		ServerAddress:           value("SERVER_ADDRESS", ":8080"),
		ContextTimeout:          contextTimeout,
		DBHost:                  value("DB_HOST", "localhost"),
		DBPort:                  value("DB_PORT", "5432"),
		DBUser:                  os.Getenv("DB_USER"),
		DBPass:                  os.Getenv("DB_PASS"),
		DBName:                  os.Getenv("DB_NAME"),
		DBSSLMode:               value("DB_SSL_MODE", "disable"),
		DBMaxConns:              dbMaxConns,
		DBMinConns:              dbMinConns,
		DBMaxConnLifetime:       dbMaxConnLifetime,
		DBMaxConnIdleTime:       dbMaxConnIdleTime,
		DBHealthCheckPeriod:     dbHealthCheckPeriod,
		AccessTokenExpiryHour:   accessExpiry,
		RefreshTokenExpiryHour:  refreshExpiry,
		AccessTokenSecret:       os.Getenv("ACCESS_TOKEN_SECRET"),
		RefreshTokenSecret:      os.Getenv("REFRESH_TOKEN_SECRET"),
		RabbitScheme:            value("RABBIT_SCHEME", "amqp"),
		RabbitUser:              os.Getenv("RABBIT_USER"),
		RabbitPass:              os.Getenv("RABBIT_PASS"),
		RabbitHost:              value("RABBIT_HOST", "localhost"),
		RabbitPort:              value("RABBIT_PORT", "5672"),
		RabbitVHost:             value("RABBIT_VHOST", ""),
		RabbitExchange:          value("RABBIT_EXCHANGE", "community.events"),
		RabbitNotificationQueue: value("RABBIT_NOTIFICATION_QUEUE", "community.notification.email"),
		RabbitReconnectInterval: rabbitReconnectInterval,
		OutboxPollInterval:      outboxPollInterval,
		EmailVerificationExpiry: emailVerificationExpiry,
		RegistrationTokenExpiry: registrationTokenExpiry,
		EmailVerificationSecret: os.Getenv("EMAIL_VERIFICATION_SECRET"),
		ResendAPIKey:            os.Getenv("RESEND_API_KEY"),
		ResendFrom:              os.Getenv("RESEND_FROM"),
	}

	if cfg.ContextTimeout <= 0 {
		return Config{}, errors.New("CONTEXT_TIMEOUT must be greater than zero")
	}
	if cfg.AccessTokenExpiryHour <= 0 {
		return Config{}, errors.New("ACCESS_TOKEN_EXPIRY_HOUR must be greater than zero")
	}
	if cfg.RefreshTokenExpiryHour <= 0 {
		return Config{}, errors.New("REFRESH_TOKEN_EXPIRY_HOUR must be greater than zero")
	}
	if cfg.DBUser == "" {
		return Config{}, errors.New("DB_USER is required")
	}
	if cfg.DBName == "" {
		return Config{}, errors.New("DB_NAME is required")
	}
	if cfg.DBMaxConns <= 0 {
		return Config{}, errors.New("DB_MAX_CONNS must be greater than zero")
	}
	if cfg.DBMinConns < 0 {
		return Config{}, errors.New("DB_MIN_CONNS cannot be negative")
	}
	if cfg.DBMinConns > cfg.DBMaxConns {
		return Config{}, errors.New("DB_MIN_CONNS cannot exceed DB_MAX_CONNS")
	}
	if cfg.AccessTokenSecret == "" {
		return Config{}, errors.New("ACCESS_TOKEN_SECRET is required")
	}
	if len(cfg.AccessTokenSecret) < 32 {
		return Config{}, errors.New("ACCESS_TOKEN_SECRET must contain at least 32 characters")
	}
	if cfg.RefreshTokenSecret == "" {
		return Config{}, errors.New("REFRESH_TOKEN_SECRET is required")
	}
	if len(cfg.RefreshTokenSecret) < 32 {
		return Config{}, errors.New("REFRESH_TOKEN_SECRET must contain at least 32 characters")
	}
	if cfg.RabbitUser == "" {
		return Config{}, errors.New("RABBIT_USER is required")
	}
	if cfg.RabbitPass == "" {
		return Config{}, errors.New("RABBIT_PASS is required")
	}
	if cfg.EmailVerificationSecret == "" {
		return Config{}, errors.New("EMAIL_VERIFICATION_SECRET is required")
	}
	if len(cfg.EmailVerificationSecret) < 32 {
		return Config{}, errors.New("EMAIL_VERIFICATION_SECRET must contain at least 32 characters")
	}
	if cfg.ResendAPIKey == "" {
		return Config{}, errors.New("RESEND_API_KEY is required")
	}
	if cfg.ResendFrom == "" {
		return Config{}, errors.New("RESEND_FROM is required")
	}
	if cfg.RabbitScheme != "amqp" && cfg.RabbitScheme != "amqps" {
		return Config{}, errors.New("RABBIT_SCHEME must be amqp or amqps")
	}
	if cfg.RabbitExchange == "" {
		return Config{}, errors.New("RABBIT_EXCHANGE is required")
	}
	if cfg.RabbitNotificationQueue == "" {
		return Config{}, errors.New("RABBIT_NOTIFICATION_QUEUE is required")
	}

	return cfg, nil
}

func value(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}

	return fallback
}

func integer(key string, fallback int) (int, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}

	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}

	return value, nil
}

func duration(key string, fallback time.Duration) (time.Duration, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}

	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration: %w", key, err)
	}

	if value <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", key)
	}

	return value, nil
}
