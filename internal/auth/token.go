package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type TokenConfig struct {
	AccessSecret  string
	RefreshSecret string
	AccessExpiry  time.Duration
	RefreshExpiry time.Duration
}

type TokenService struct {
	accessSecret  []byte
	refreshSecret []byte
	accessExpiry  time.Duration
	refreshExpiry time.Duration
}

type tokenClaims struct {
	TokenType string `json:"token_type"`
	jwt.RegisteredClaims
}

func NewTokenService(config TokenConfig) *TokenService {
	return &TokenService{
		accessSecret: []byte(config.AccessSecret), refreshSecret: []byte(config.RefreshSecret),
		accessExpiry: config.AccessExpiry, refreshExpiry: config.RefreshExpiry,
	}
}

func (s *TokenService) IssuePair(userID int64) (TokenResponse, []byte, time.Time, error) {
	access, _, err := s.create(userID, "access", s.accessExpiry, s.accessSecret)
	if err != nil {
		return TokenResponse{}, nil, time.Time{}, err
	}
	refresh, refreshExpiresAt, err := s.create(userID, "refresh", s.refreshExpiry, s.refreshSecret)
	if err != nil {
		return TokenResponse{}, nil, time.Time{}, err
	}
	return TokenResponse{AccessToken: access, RefreshToken: refresh}, s.HashRefresh(refresh), refreshExpiresAt, nil
}

func (s *TokenService) ParseAccess(raw string) (int64, error) {
	return s.parse(raw, "access", s.accessSecret, ErrInvalidAccessToken)
}

func (s *TokenService) ParseRefresh(raw string) (int64, error) {
	return s.parse(raw, "refresh", s.refreshSecret, ErrInvalidRefreshToken)
}

func (s *TokenService) HashRefresh(raw string) []byte {
	mac := hmac.New(sha256.New, s.refreshSecret)
	_, _ = mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func (s *TokenService) create(userID int64, tokenType string, expiry time.Duration, secret []byte) (string, time.Time, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(expiry)
	jti, err := randomHex(16)
	if err != nil {
		return "", time.Time{}, err
	}
	claims := tokenClaims{TokenType: tokenType, RegisteredClaims: jwt.RegisteredClaims{
		Subject: strconv.FormatInt(userID, 10), ID: jti,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expiresAt),
	}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	return token, expiresAt, err
}

func (s *TokenService) parse(raw, expectedType string, secret []byte, invalidError error) (int64, error) {
	claims := &tokenClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, invalidError
		}
		return secret, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !token.Valid || claims.TokenType != expectedType || claims.Subject == "" || claims.ID == "" {
		return 0, invalidError
	}
	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 {
		return 0, invalidError
	}
	return userID, nil
}
