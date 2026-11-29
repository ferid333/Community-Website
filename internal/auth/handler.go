package auth

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
)

func Handler() http.Handler {
	r := chi.NewRouter()
	r.Get("/example", exampleUser)

	return r
}

func exampleUser(w http.ResponseWriter, _ *http.Request) {
	user := User{
		ID:        1,
		Username:  "example_user",
		Email:     "user@example.com",
		CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(user)
}
