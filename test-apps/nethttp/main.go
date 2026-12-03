package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/middleware"
)

type Todo struct {
	ID        int    `json:"id"`
	Text      string `json:"text"`
	Completed bool   `json:"completed"`
}

var (
	todos = []Todo{
		{ID: 1, Text: "Learn Go", Completed: false},
		{ID: 2, Text: "Integrate Argos", Completed: true},
	}
	nextID = 3
	mu     sync.Mutex
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		apiKey = "test-key"
	}
	baseURL := envOr("ARGOS_BASE_URL", "http://127.0.0.1:19090")
	envID := envOr("ARGOS_ENVIRONMENT_ID", "11111111-1111-1111-1111-111111111111")
	client, err := argos.NewClient(apiKey,
		argos.WithBaseURL(baseURL),
		argos.WithEnvironmentID(envID),
	)
	if err != nil {
		log.Fatalf("argos: %v", err)
	}
	defer client.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "framework": "net/http"})
	})
	mux.HandleFunc("/api/todos", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			defer mu.Unlock()
			writeJSON(w, 200, todos)
		case http.MethodPost:
			var body struct {
				Text string `json:"text"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, 400, map[string]any{"error": "bad_json"})
				return
			}
			mu.Lock()
			todo := Todo{ID: nextID, Text: body.Text}
			nextID++
			todos = append(todos, todo)
			mu.Unlock()
			writeJSON(w, 200, todo)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	handler := middleware.HTTP(client, &middleware.HTTPConfig{Mode: "sync"})(mux)

	port := getenv("PORT", "8005")
	log.Printf("[net/http] http://localhost:%s", port)
	log.Fatal(http.ListenAndServe(":"+port, handler))
}

func getenv(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}
