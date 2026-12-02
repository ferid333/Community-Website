package notification

import "time"

const EmailVerificationRoutingKey = "notification.email.verification.requested"

type EmailVerificationRequested struct {
	EventID   string    `json:"event_id"`
	UserID    int64     `json:"user_id"`
	Email     string    `json:"email"`
	FullName  string    `json:"full_name"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}
