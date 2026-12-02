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
	"strconv"
	"strings"
	"time"

	"github.com/ferid333/Community-Website/internal/notification"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidRegistration = errors.New("invalid registration")
	ErrUserExists          = errors.New("username or email already exists")
	ErrInvalidCredentials  = errors.New("invalid username, email, or password")
	ErrEmailNotVerified    = errors.New("email is not verified")
	ErrInvalidVerification = errors.New("invalid or expired verification code")
)

type RegistrationError struct {
	Message string
}

func (e RegistrationError) Error() string {
	return e.Message
}

func (e RegistrationError) Unwrap() error {
	return ErrInvalidRegistration
}

type userRepository interface {
	CreatePendingVerification(ctx context.Context, user User, codeHash []byte, expiresAt time.Time, event notification.EmailVerificationRequested) (User, error)
	FindByIdentifier(ctx context.Context, identifier string) (User, error)
	ConfirmEmail(ctx context.Context, email string, codeHash []byte) error
}

type Service struct {
	repository         userRepository
	accessTokenSecret  []byte
	refreshTokenSecret []byte
	accessTokenExpiry  time.Duration
	refreshTokenExpiry time.Duration
	verificationSecret []byte
	verificationExpiry time.Duration
}

type TokenConfig struct {
	AccessSecret  string
	RefreshSecret string
	AccessExpiry  time.Duration
	RefreshExpiry time.Duration
}

type VerificationConfig struct {
	Secret string
	Expiry time.Duration
}

func NewService(repository userRepository, tokens TokenConfig, verification VerificationConfig) *Service {
	return &Service{
		repository:         repository,
		accessTokenSecret:  []byte(tokens.AccessSecret),
		refreshTokenSecret: []byte(tokens.RefreshSecret),
		accessTokenExpiry:  tokens.AccessExpiry,
		refreshTokenExpiry: tokens.RefreshExpiry,
		verificationSecret: []byte(verification.Secret),
		verificationExpiry: verification.Expiry,
	}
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
	if user.EmailVerifiedAt == nil {
		return LoginResponse{}, ErrEmailNotVerified
	}

	accessToken, err := createToken(user.ID, "access", s.accessTokenExpiry, s.accessTokenSecret)
	if err != nil {
		return LoginResponse{}, err
	}

	refreshToken, err := createToken(user.ID, "refresh", s.refreshTokenExpiry, s.refreshTokenSecret)
	if err != nil {
		return LoginResponse{}, err
	}

	return LoginResponse{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

func createToken(userID int64, tokenType string, expiry time.Duration, secret []byte) (string, error) {
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"sub":        strconv.FormatInt(userID, 10),
		"token_type": tokenType,
		"iat":        now.Unix(),
		"exp":        now.Add(expiry).Unix(),
	}

	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
}

func (s *Service) Register(ctx context.Context, request UserRegisterRequest) (User, error) {
	request.Username = strings.TrimSpace(request.Username)
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	request.FullName = strings.TrimSpace(request.FullName)

	birthdate, err := validateRegistration(request)
	if err != nil {
		return User{}, err
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}

	code, err := verificationCode()
	if err != nil {
		return User{}, err
	}
	expiresAt := time.Now().UTC().Add(s.verificationExpiry)
	eventID, err := randomHex(16)
	if err != nil {
		return User{}, err
	}

	user := User{
		Username:     request.Username,
		Email:        request.Email,
		PasswordHash: string(passwordHash),
		FullName:     request.FullName,
		Birthdate:    birthdate,
	}

	event := notification.EmailVerificationRequested{
		EventID:   eventID,
		Email:     user.Email,
		FullName:  user.FullName,
		Code:      code,
		ExpiresAt: expiresAt,
	}

	return s.repository.CreatePendingVerification(
		ctx,
		user,
		s.hashVerificationCode(user.Email, code),
		expiresAt,
		event,
	)
}

func (s *Service) ConfirmEmail(ctx context.Context, request ConfirmEmailRequest) error {
	email := strings.ToLower(strings.TrimSpace(request.Email))
	code := strings.TrimSpace(request.Code)
	if email == "" || len(code) != 6 {
		return ErrInvalidVerification
	}

	return s.repository.ConfirmEmail(ctx, email, s.hashVerificationCode(email, code))
}

func (s *Service) hashVerificationCode(email, code string) []byte {
	mac := hmac.New(sha256.New, s.verificationSecret)
	_, _ = mac.Write([]byte(email + ":" + code))
	return mac.Sum(nil)
}

func verificationCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", fmt.Errorf("generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", value.Int64()), nil
}

func randomHex(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate event ID: %w", err)
	}
	return hex.EncodeToString(value), nil
}

func validateRegistration(request UserRegisterRequest) (time.Time, error) {
	if len(request.Username) < 3 || len(request.Username) > 30 {
		return time.Time{}, registrationError("username must contain 3 to 30 characters")
	}

	address, err := mail.ParseAddress(request.Email)
	if err != nil || address.Address != request.Email || len(request.Email) > 254 {
		return time.Time{}, registrationError("email must be valid")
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
		return time.Time{}, registrationError("birthdate cannot be less than 13 years")
	}

	return birthdate, nil
}

func registrationError(message string) error {
	return RegistrationError{Message: message}
}
