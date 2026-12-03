package email

import (
	"context"
	"fmt"
	"html"

	"github.com/ferid333/Community-Website/internal/notification"
	"github.com/resend/resend-go/v4"
)

type ResendSender struct {
	client *resend.Client
	from   string
}

func NewResendSender(apiKey, from string) *ResendSender {
	return &ResendSender{
		client: resend.NewClient(apiKey),
		from:   from,
	}
}

func (s *ResendSender) SendVerification(ctx context.Context, event notification.EmailVerificationRequested) error {
	code := html.EscapeString(event.Code)

	_, err := s.client.Emails.SendWithOptions(
		ctx,
		&resend.SendEmailRequest{
			From:    s.from,
			To:      []string{event.Email},
			Subject: "Confirm your Community account",
			Text: fmt.Sprintf(
				"Hello,\n\nYour email verification code is %s. It expires at %s.\n\nIf you did not request this code, ignore this email.",
				event.Code,
				event.ExpiresAt.UTC().Format("2006-01-02 15:04 MST"),
			),
			Html: fmt.Sprintf(
				"<p>Hello,</p><p>Your email verification code is:</p><p style=\"font-size:28px;font-weight:bold;letter-spacing:4px\">%s</p><p>This code expires at %s.</p><p>If you did not request this code, ignore this email.</p>",
				code,
				html.EscapeString(event.ExpiresAt.UTC().Format("2006-01-02 15:04 MST")),
			),
		},
		&resend.SendEmailOptions{IdempotencyKey: event.EventID},
	)
	if err != nil {
		return fmt.Errorf("send verification email with Resend: %w", err)
	}

	return nil
}

func (s *ResendSender) SendPasswordReset(ctx context.Context, event notification.PasswordResetRequested) error {
	code := html.EscapeString(event.Code)
	_, err := s.client.Emails.SendWithOptions(
		ctx,
		&resend.SendEmailRequest{
			From:    s.from,
			To:      []string{event.Email},
			Subject: "Reset your Community password",
			Text: fmt.Sprintf(
				"Your password reset code is %s. It expires at %s.\n\nIf you did not request a password reset, ignore this email.",
				event.Code,
				event.ExpiresAt.UTC().Format("2006-01-02 15:04 MST"),
			),
			Html: fmt.Sprintf(
				"<p>Your password reset code is:</p><p style=\"font-size:28px;font-weight:bold;letter-spacing:4px\">%s</p><p>This code expires at %s.</p><p>If you did not request a password reset, ignore this email.</p>",
				code,
				html.EscapeString(event.ExpiresAt.UTC().Format("2006-01-02 15:04 MST")),
			),
		},
		&resend.SendEmailOptions{IdempotencyKey: event.EventID},
	)
	if err != nil {
		return fmt.Errorf("send password reset email with Resend: %w", err)
	}
	return nil
}
