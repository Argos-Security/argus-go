// Command fake-argos is a local, deterministic stand-in for the Argos
// gateway used by the integration jobs and the example apps.
//
// It implements just enough of the real contract to prove the SDKs:
//   - GET  /api/v1/me                      -> environment id
//   - GET  /api/v1/spec                    -> minimal OpenAPI document
//   - POST /api/v1/ingest                  -> strict v2 parse; BLOCK on <script>
//   - POST /api/v1/ingest/batch            -> event_ids
//   - GET  /api/v1/admin/blocklist/*/check -> not blocked
//   - POST/DELETE /api/v1/admin/blocklist  -> echo an entry
//
// It never talks to the internet and holds no credentials.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
)

const spec = `{"openapi":"3.0.0","info":{"title":"fake","version":"1"},` +
	`"paths":{"/":{"get":{"responses":{"200":{"description":"ok"}}}},` +
	`"/api/todos":{"get":{"responses":{"200":{"description":"ok"}}},` +
	`"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["text"],` +
	`"properties":{"text":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`

func main() {
	port := os.Getenv("FAKE_ARGOS_PORT")
	if port == "" {
		port = "19090"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{
			"environment_id": "11111111-1111-1111-1111-111111111111",
		})
	})
	mux.HandleFunc("/api/v1/spec", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{"spec": spec})
	})
	mux.HandleFunc("/api/v1/ingest", ingest)
	mux.HandleFunc("/api/v1/ingest/batch", batch)
	mux.HandleFunc("/api/v1/admin/blocklist/ip/check", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{"blocked": false, "reason": ""})
	})
	mux.HandleFunc("/api/v1/admin/blocklist/user/check", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{"blocked": false, "reason": ""})
	})
	mux.HandleFunc("/api/v1/admin/blocklist", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, 200, []interface{}{})
			return
		}
		writeJSON(w, 200, map[string]interface{}{
			"id": "fake-entry", "type": "ip", "value": "203.0.113.7",
		})
	})
	mux.HandleFunc("/api/v1/admin/blocklist/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{})
	})
	log.Printf("fake argos listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}

func ingest(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") == "" || r.Header.Get("X-Environment-ID") == "" {
		writeJSON(w, 400, map[string]string{"error": "X-API-Key and X-Environment-ID are required"})
		return
	}
	var body struct {
		Payload  map[string]interface{} `json:"payload"`
		Metadata map[string]string      `json:"metadata"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return
	}
	if msg := parseV2(body.Payload); msg != "" {
		writeJSON(w, 400, map[string]string{"error": msg})
		return
	}
	if blocked(body.Payload) {
		writeJSON(w, 403, map[string]interface{}{
			"verdict": "BLOCK", "anomaly_score": 0.97,
			"event_id": "evt_blocked", "reason": "xss payload",
		})
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"verdict": "ALLOW", "anomaly_score": 0.02,
		"event_id": "evt_allowed", "reason": "ok",
	})
}

func batch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events []struct {
			Payload map[string]interface{} `json:"payload"`
		} `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return
	}
	ids := make([]string, 0, len(body.Events))
	for i, e := range body.Events {
		if msg := parseV2(e.Payload); msg != "" {
			writeJSON(w, 400, map[string]string{"error": msg})
			return
		}
		ids = append(ids, "evt_"+string(rune('0'+i%10)))
	}
	writeJSON(w, 200, map[string]interface{}{"event_ids": ids, "status": "accepted"})
}

func parseV2(payload map[string]interface{}) string {
	if payload == nil {
		return "payload is required"
	}
	if v, _ := payload["schema_version"].(float64); int(v) != 2 {
		return "schema_version must be 2"
	}
	event, ok := payload["event"].(map[string]interface{})
	if !ok {
		return "event is required"
	}
	for _, f := range []string{"type", "method", "path"} {
		if s, _ := event[f].(string); s == "" {
			return "event." + f + " is required"
		}
	}
	actor, ok := payload["actor"].(map[string]interface{})
	if !ok {
		return "actor is required"
	}
	if s, _ := actor["ip"].(string); s == "" {
		return "actor.ip is required"
	}
	return ""
}

func blocked(payload map[string]interface{}) bool {
	data, _ := payload["data"].(map[string]interface{})
	body, _ := data["body"].(string)
	return strings.Contains(strings.ToLower(body), "<script")
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
