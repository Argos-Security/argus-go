//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/middleware"
)

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set ARGOS_API_KEY environment variable")
	}

	client, err := argos.NewClient(
		apiKey,
		argos.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	mux := http.NewServeMux()

	handler := middleware.HTTP(client, &middleware.HTTPConfig{
		Mode:           "sync",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
		IdentityHeader: "X-User-ID",
	})(mux)

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status": "ok", "framework": "net/http"}`))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message": "Net/HTTP server with argos middleware"}`))
	})

	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message": "Protected endpoint", "verdict": "allow"}`))
	})

	fmt.Println("Net/HTTP test server running on :8893")
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health        - Health check")
	fmt.Println("  GET  /              - Public endpoint")
	fmt.Println("  GET  /protected     - Protected with argos")

	log.Fatal(http.ListenAndServe(":8893", handler))
}
