package auth

import "time"

type User struct {
	ID              int64      `json:"id" db:"id"`
	Username        string     `json:"username" db:"username"`
	Email           string     `json:"email" db:"email"`
	PasswordHash    string     `json:"-" db:"password_hash"`
	FullName        string     `json:"full_name" db:"full_name"`
	Birthdate       time.Time  `json:"birthdate" db:"birthdate"`
	CreatedAt       time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt       *time.Time `json:"updated_at" db:"updated_at"`
	EmailVerifiedAt *time.Time `json:"email_verified_at" db:"email_verified_at"`
}

type UserRegisterRequest struct {
	RegistrationToken string `json:"registration_token"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	Birthdate         string `json:"birthdate"`
	FullName          string `json:"full_name"`
}

type RegistrationEmailRequest struct {
	Email string `json:"email"`
}

type VerifyRegistrationRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type VerifyRegistrationResponse struct {
	RegistrationToken string `json:"registration_token"`
	ExpiresInSeconds  int64  `json:"expires_in_seconds"`
}

type UserLoginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

type LoginResponse struct {
	User         User   `json:"user"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

type ResetPasswordRequest struct {
	Email       string `json:"email"`
	Code        string `json:"code"`
	NewPassword string `json:"new_password"`
}
