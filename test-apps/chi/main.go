package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/go-chi/chi/v5"
	"gitlab.com/argossecops/argos-go/argos"
	"gitlab.com/argossecops/argos-go/middleware"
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

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		apiKey = "argus_env_f52569707c0778c53a85203022e59a95"
	}
	client, err := argos.NewClient(apiKey)
	if err != nil {
		log.Fatalf("argos: %v", err)
	}
	defer client.Close()

	r := chi.NewRouter()
	r.Use(middleware.Chi(client, &middleware.ChiMiddlewareConfig{Mode: "sync"}))

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "framework": "chi"})
	})
	r.Get("/api/todos", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, 200, todos)
	})
	r.Post("/api/todos", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Text string `json:"text"` }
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
	})

	port := getenv("PORT", "8004")
	log.Printf("[chi] http://localhost:%s", port)
	log.Fatal(http.ListenAndServe(":"+port, r))
}

func getenv(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}
