package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/Jidar0x0/argus-go/argus"
)

var (
	argusClient *argus.Client
	port        = os.Getenv("PORT")
)

func init() {
	if port == "" {
		port = "8888"
	}
}

func main() {
	apiKey := os.Getenv("JIDAR_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set JIDAR_API_KEY environment variable")
	}

	var err error
	argusClient, err = argus.NewClient(
		apiKey,
		argus.WithBaseURL("http://localhost:7656"),
		argus.WithMaxRetries(3),
	)
	if err != nil {
		log.Fatalf("Failed to create Argus client: %v", err)
	}
	defer argusClient.Close()

	http.HandleFunc("/health", healthHandler)
	http.HandleFunc("/ingest", ingestHandler)
	http.HandleFunc("/ingest/login", loginHandler)
	http.HandleFunc("/ingest/sqli", sqliHandler)
	http.HandleFunc("/ingest/xss", xssHandler)

	log.Printf("Test API running on :%s", port)
	log.Printf("Endpoints:")
	log.Printf("  GET  /health                    - Health check")
	log.Printf("  POST /ingest                    - Generic event ingestion")
	log.Printf("  POST /ingest/login              - Login event (test normal)")
	log.Printf("  POST /ingest/sqli               - SQL injection test")
	log.Printf("  POST /ingest/xss                - XSS test")
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	argusHealth, err := argusClient.HealthCheck()
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"api_status":    "ok",
		"argus_backend": argusHealth,
	})
}

func ingestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var payload map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	event, err := argusClient.Ingest(payload, map[string]string{
		"source":     "test-api",
		"externalID": r.RemoteAddr,
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("Argus error: %v", err), http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"event":    event,
		"decision": event.Decision,
	})
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		UserID   string `json:"user_id"`
		IP       string `json:"ip_address"`
		Status   string `json:"status"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	event, err := argusClient.Ingest(map[string]interface{}{
		"event_type": "login",
		"user_id":    req.UserID,
		"ip_address": req.IP,
		"status":     req.Status,
	}, map[string]string{
		"source":     "test-api",
		"externalID": req.UserID,
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("Argus error: %v", err), http.StatusInternalServerError)
		return
	}

	decision, _ := argusClient.GetDecision(event.ID)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"event":    event,
		"decision": decision,
	})
}

func sqliHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	event, err := argusClient.Ingest(map[string]interface{}{
		"event_type": "request",
		"method":     "GET",
		"path":       "/api/users?id=1' OR '1'='1",
		"query":      "id=1' OR '1'='1",
		"headers": map[string]string{
			"User-Agent": "test",
		},
	}, map[string]string{
		"source":     "test-api",
		"externalID": "sqli-test",
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("Argus error: %v", err), http.StatusInternalServerError)
		return
	}

	decision, _ := argusClient.GetDecision(event.ID)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"event":    event,
		"decision": decision,
	})
}

func xssHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	event, err := argusClient.Ingest(map[string]interface{}{
		"event_type": "request",
		"method":     "POST",
		"path":       "/api/comment",
		"body":       "<script>alert('xss')</script>",
	}, map[string]string{
		"source":     "test-api",
		"externalID": "xss-test",
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("Argus error: %v", err), http.StatusInternalServerError)
		return
	}

	decision, _ := argusClient.GetDecision(event.ID)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"event":    event,
		"decision": decision,
	})
}
