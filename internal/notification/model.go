package notification

import "time"

const EmailVerificationRoutingKey = "notification.email.verification.requested"
const PasswordResetRoutingKey = "notification.email.password-reset.requested"

type EmailVerificationRequested struct {
	EventID   string    `json:"event_id"`
	Email     string    `json:"email"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PasswordResetRequested struct {
	EventID   string    `json:"event_id"`
	Email     string    `json:"email"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}
