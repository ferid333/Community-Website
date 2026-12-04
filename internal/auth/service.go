package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"strings"
	"time"

	"github.com/ferid333/Community-Website/internal/notification"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidRegistration      = errors.New("invalid registration")
	ErrUserExists               = errors.New("username or email already exists")
	ErrInvalidCredentials       = errors.New("invalid username, email, or password")
	ErrInvalidVerification      = errors.New("invalid or expired verification code")
	ErrInvalidRegistrationToken = errors.New("invalid or expired registration token")
	ErrVerificationRateLimited  = errors.New("verification email requested too frequently")
	ErrInvalidRefreshToken      = errors.New("invalid or expired refresh token")
	ErrInvalidPasswordReset     = errors.New("invalid or expired password reset code")
	ErrInvalidAccessToken       = errors.New("invalid or expired access token")
)

type RegistrationError struct{ Message string }

func (e RegistrationError) Error() string { return e.Message }
func (e RegistrationError) Unwrap() error { return ErrInvalidRegistration }

type userRepository interface {
	StartRegistration(context.Context, string, []byte, time.Time, notification.EmailVerificationRequested) error
	ResendVerification(context.Context, string, []byte, time.Time, notification.EmailVerificationRequested) error
	VerifyRegistration(context.Context, string, []byte, []byte, time.Time) error
	CompleteRegistration(context.Context, []byte, User) (User, error)
	FindByIdentifier(context.Context, string) (User, error)
	StoreRefreshToken(context.Context, int64, []byte, time.Time) error
	RotateRefreshToken(context.Context, int64, []byte, []byte, time.Time) error
	StartPasswordReset(context.Context, string, []byte, time.Time, notification.PasswordResetRequested) error
	ResetPassword(context.Context, string, []byte, string) error
	RevokeRefreshToken(context.Context, int64, []byte) error
	RevokeAllRefreshTokens(context.Context, int64) error
}

type Service struct {
	repository              userRepository
	tokens                  *TokenService
	verificationSecret      []byte
	verificationExpiry      time.Duration
	registrationTokenExpiry time.Duration
}

type VerificationConfig struct {
	Secret                  string
	Expiry                  time.Duration
	RegistrationTokenExpiry time.Duration
}

func NewService(repository userRepository, tokens *TokenService, verification VerificationConfig) *Service {
	return &Service{
		repository: repository, tokens: tokens, verificationSecret: []byte(verification.Secret),
		verificationExpiry: verification.Expiry, registrationTokenExpiry: verification.RegistrationTokenExpiry,
	}
}

func (s *Service) StartRegistration(ctx context.Context, request RegistrationEmailRequest) error {
	email, err := validateEmail(request.Email)
	if err != nil {
		return err
	}
	codeHash, expiresAt, event, err := s.newVerification(email)
	if err != nil {
		return err
	}
	return s.repository.StartRegistration(ctx, email, codeHash, expiresAt, event)
}

func (s *Service) ResendVerification(ctx context.Context, request RegistrationEmailRequest) error {
	email, err := validateEmail(request.Email)
	if err != nil {
		return nil
	}
	codeHash, expiresAt, event, err := s.newVerification(email)
	if err != nil {
		return err
	}
	err = s.repository.ResendVerification(ctx, email, codeHash, expiresAt, event)
	if errors.Is(err, ErrUserExists) || errors.Is(err, ErrVerificationRateLimited) {
		return nil
	}
	return err
}

func (s *Service) VerifyRegistration(ctx context.Context, request VerifyRegistrationRequest) (VerifyRegistrationResponse, error) {
	email := strings.ToLower(strings.TrimSpace(request.Email))
	code := strings.TrimSpace(request.Code)
	if email == "" || len(code) != 6 {
		return VerifyRegistrationResponse{}, ErrInvalidVerification
	}

	token, err := randomHex(32)
	if err != nil {
		return VerifyRegistrationResponse{}, err
	}
	expiresAt := time.Now().UTC().Add(s.registrationTokenExpiry)
	err = s.repository.VerifyRegistration(ctx, email, s.hash("verification", email+":"+code), s.hash("registration-token", token), expiresAt)
	if err != nil {
		return VerifyRegistrationResponse{}, err
	}
	return VerifyRegistrationResponse{RegistrationToken: token, ExpiresInSeconds: int64(s.registrationTokenExpiry.Seconds())}, nil
}

func (s *Service) Register(ctx context.Context, request UserRegisterRequest) (User, error) {
	request.RegistrationToken = strings.TrimSpace(request.RegistrationToken)
	request.Username = strings.TrimSpace(request.Username)
	request.FullName = strings.TrimSpace(request.FullName)
	if request.RegistrationToken == "" {
		return User{}, ErrInvalidRegistrationToken
	}

	birthdate, err := validateRegistration(request)
	if err != nil {
		return User{}, err
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	return s.repository.CompleteRegistration(ctx, s.hash("registration-token", request.RegistrationToken), User{
		Username: request.Username, PasswordHash: string(passwordHash), FullName: request.FullName, Birthdate: birthdate,
	})
}

func (s *Service) Login(ctx context.Context, request UserLoginRequest) (LoginResponse, error) {
	identifier := strings.TrimSpace(request.Identifier)
	if identifier == "" || request.Password == "" {
		return LoginResponse{}, ErrInvalidCredentials
	}
	user, err := s.repository.FindByIdentifier(ctx, identifier)
	if err != nil {
		return LoginResponse{}, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(request.Password)); err != nil {
		return LoginResponse{}, ErrInvalidCredentials
	}
	tokens, refreshHash, refreshExpiresAt, err := s.tokens.IssuePair(user.ID)
	if err != nil {
		return LoginResponse{}, err
	}
	if err := s.repository.StoreRefreshToken(ctx, user.ID, refreshHash, refreshExpiresAt); err != nil {
		return LoginResponse{}, err
	}
	return LoginResponse{User: user, AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken}, nil
}

func (s *Service) Refresh(ctx context.Context, request RefreshTokenRequest) (TokenResponse, error) {
	raw := strings.TrimSpace(request.RefreshToken)
	userID, err := s.tokens.ParseRefresh(raw)
	if err != nil {
		return TokenResponse{}, ErrInvalidRefreshToken
	}

	tokens, newHash, newExpiresAt, err := s.tokens.IssuePair(userID)
	if err != nil {
		return TokenResponse{}, err
	}
	if err := s.repository.RotateRefreshToken(ctx, userID, s.tokens.HashRefresh(raw), newHash, newExpiresAt); err != nil {
		if errors.Is(err, ErrInvalidRefreshToken) {
			return TokenResponse{}, ErrInvalidRefreshToken
		}
		return TokenResponse{}, err
	}
	return tokens, nil
}

func (s *Service) ForgotPassword(ctx context.Context, request ForgotPasswordRequest) error {
	email, err := validateEmail(request.Email)
	if err != nil {
		return nil
	}
	code, err := verificationCode()
	if err != nil {
		return err
	}
	eventID, err := randomHex(16)
	if err != nil {
		return err
	}
	expiresAt := time.Now().UTC().Add(s.verificationExpiry)
	event := notification.PasswordResetRequested{EventID: eventID, Email: email, Code: code, ExpiresAt: expiresAt}
	err = s.repository.StartPasswordReset(ctx, email, s.hash("password-reset", email+":"+code), expiresAt, event)
	if errors.Is(err, ErrVerificationRateLimited) {
		return nil
	}
	return err
}

func (s *Service) ResetPassword(ctx context.Context, request ResetPasswordRequest) error {
	email := strings.ToLower(strings.TrimSpace(request.Email))
	code := strings.TrimSpace(request.Code)
	if email == "" || len(code) != 6 || len(request.NewPassword) < 8 || len(request.NewPassword) > 72 {
		return ErrInvalidPasswordReset
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(request.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.repository.ResetPassword(ctx, email, s.hash("password-reset", email+":"+code), string(passwordHash))
}

func (s *Service) Logout(ctx context.Context, request RefreshTokenRequest) error {
	raw := strings.TrimSpace(request.RefreshToken)
	userID, err := s.tokens.ParseRefresh(raw)
	if err != nil {
		return ErrInvalidRefreshToken
	}
	return s.repository.RevokeRefreshToken(ctx, userID, s.tokens.HashRefresh(raw))
}

func (s *Service) LogoutAll(ctx context.Context, userID int64) error {
	if userID <= 0 {
		return ErrInvalidAccessToken
	}
	return s.repository.RevokeAllRefreshTokens(ctx, userID)
}

func (s *Service) newVerification(email string) ([]byte, time.Time, notification.EmailVerificationRequested, error) {
	code, err := verificationCode()
	if err != nil {
		return nil, time.Time{}, notification.EmailVerificationRequested{}, err
	}
	eventID, err := randomHex(16)
	if err != nil {
		return nil, time.Time{}, notification.EmailVerificationRequested{}, err
	}
	expiresAt := time.Now().UTC().Add(s.verificationExpiry)
	event := notification.EmailVerificationRequested{EventID: eventID, Email: email, Code: code, ExpiresAt: expiresAt}
	return s.hash("verification", email+":"+code), expiresAt, event, nil
}

func (s *Service) hash(purpose, value string) []byte {
	mac := hmac.New(sha256.New, s.verificationSecret)
	_, _ = mac.Write([]byte(purpose + ":" + value))
	return mac.Sum(nil)
}

func verificationCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", fmt.Errorf("generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", value.Int64()), nil
}

func randomHex(byteCount int) (string, error) {
	value := make([]byte, byteCount)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate random value: %w", err)
	}
	return hex.EncodeToString(value), nil
}

func validateEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || len(email) > 254 {
		return "", registrationError("email must be valid")
	}
	return email, nil
}

func validateRegistration(request UserRegisterRequest) (time.Time, error) {
	if len(request.Username) < 3 || len(request.Username) > 30 {
		return time.Time{}, registrationError("username must contain 3 to 30 characters")
	}
	if len(request.Password) < 8 || len(request.Password) > 72 {
		return time.Time{}, registrationError("password must contain 8 to 72 characters")
	}
	if request.FullName == "" || len(request.FullName) > 100 {
		return time.Time{}, registrationError("full_name must contain 1 to 100 characters")
	}
	birthdate, err := time.Parse("2006-01-02", request.Birthdate)
	if err != nil {
		return time.Time{}, registrationError("birthdate must use YYYY-MM-DD format")
	}
	if birthdate.After(time.Now().UTC().AddDate(-13, 0, 0)) {
		return time.Time{}, registrationError("user must be at least 13 years old")
	}
	return birthdate, nil
}

func registrationError(message string) error { return RegistrationError{Message: message} }
