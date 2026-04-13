//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	apiKey := os.Getenv("JIDAR_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set JIDAR_API_KEY environment variable")
	}

	client, err := jidar.NewClient(
		apiKey,
		jidar.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	r := chi.NewRouter()

	r.Use(middleware.Chi(client, &middleware.ChiMiddlewareConfig{
		Mode:           "sync",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
		IdentityHeader: "X-User-ID",
	}))

	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status": "ok", "framework": "chi"}`))
	})

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message": "Chi server with Jidar middleware"}`))
	})

	r.Get("/protected", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message": "Protected endpoint", "verdict": "allow"}`))
	})

	fmt.Println("Chi test server running on :8891")
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health        - Health check")
	fmt.Println("  GET  /              - Public endpoint")
	fmt.Println("  GET  /protected     - Protected with Jidar")

	http.ListenAndServe(":8891", r)
}
