package argos_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Argos-Security/argus-go/argos"
)

// strictServer mimics services/ingestion: it parses the v2 event and rejects
// any request missing event.type/method/path or actor.ip.
type strictServer struct {
	ingestCalls int32
	headerFails int32
}

func (s *strictServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/ingest":
		atomic.AddInt32(&s.ingestCalls, 1)
		if r.Header.Get("X-API-Key") == "" || r.Header.Get("X-Environment-ID") == "" {
			atomic.AddInt32(&s.headerFails, 1)
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"missing required headers"}`))
			return
		}
		if r.Header.Get("Authorization") != "" {
			atomic.AddInt32(&s.headerFails, 1)
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"unexpected Authorization header"}`))
			return
		}
		var body struct {
			Payload  map[string]interface{} `json:"payload"`
			Metadata map[string]string      `json:"metadata"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			return
		}
		if msg := parseV2(body.Payload, body.Metadata); msg != "" {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
			return
		}
		payload := body.Payload
		if blocked(payload) {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"verdict": "BLOCK", "anomaly_score": 0.92,
				"event_id": "evt_block", "reason": "xss",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"verdict": "ALLOW", "anomaly_score": 0.01,
			"event_id": "evt_allow", "reason": "ok",
		})
	case "/api/v1/ingest/batch":
		var body struct {
			Events []struct {
				Payload  map[string]interface{} `json:"payload"`
				Metadata map[string]string      `json:"metadata"`
			} `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ids := make([]string, 0, len(body.Events))
		for i, e := range body.Events {
			if msg := parseV2(e.Payload, e.Metadata); msg != "" {
				w.WriteHeader(400)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
				return
			}
			ids = append(ids, "evt_"+string(rune('0'+i)))
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"event_ids": ids, "status": "accepted"})
	case "/api/v1/admin/blocklist/ip/check", "/api/v1/admin/blocklist/user/check":
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"blocked": false})
	case "/api/v1/admin/blocklist":
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": "b1", "type": "ip"})
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

func parseV2(payload map[string]interface{}, metadata map[string]string) string {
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
	for _, field := range []string{"type", "method", "path"} {
		if s, _ := event[field].(string); s == "" {
			return "event." + field + " is required"
		}
	}
	if s, _ := event["timestamp"].(string); s == "" {
		return "event.timestamp is required"
	}
	actor, ok := payload["actor"].(map[string]interface{})
	if !ok {
		return "actor is required"
	}
	if s, _ := actor["ip"].(string); s == "" {
		return "actor.ip is required"
	}
	if _, ok := payload["data"].(map[string]interface{}); !ok {
		return "data is required"
	}
	if metadata["env_id"] == "" {
		return "metadata.env_id is required"
	}
	return ""
}

func blocked(payload map[string]interface{}) bool {
	if data, ok := payload["data"].(map[string]interface{}); ok {
		if body, ok := data["body"].(string); ok && strings.Contains(strings.ToLower(body), "<script") {
			return true
		}
	}
	if event, ok := payload["event"].(map[string]interface{}); ok {
		if p, ok := event["path"].(string); ok && strings.Contains(strings.ToLower(p), "xss") {
			return true
		}
	}
	return false
}

func newContractClient(t *testing.T, srv *httptest.Server) *argos.Client {
	t.Helper()
	client, err := argos.NewClient(
		"secret",
		argos.WithBaseURL(srv.URL),
		argos.WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
		argos.WithMaxRetries(0),
		argos.WithTimeout(2*time.Second),
		argos.WithFlushInterval(0),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestContract_FlatEventNormalizedHeadersAndAllow(t *testing.T) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client := newContractClient(t, srv)
	defer client.Close()

	event, err := client.Ingest(map[string]interface{}{
		"event_type": "login",
		"user_id":    "user123",
		"status":     "success",
		"client_ip":  "203.0.113.7",
	}, nil)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if event.Signal != "ALLOW" || event.ID != "evt_allow" {
		t.Fatalf("event = %+v", event)
	}
	if strict.ingestCalls != 1 || strict.headerFails != 0 {
		t.Fatalf("calls=%d headerFails=%d", strict.ingestCalls, strict.headerFails)
	}
}

func TestContract_BlockResponseSurfaced(t *testing.T) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client := newContractClient(t, srv)
	defer client.Close()

	event, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request",
		"method":     "POST",
		"path":       "/api/todos",
		"user_id":    "u",
		"client_ip":  "203.0.113.7",
		"data":       map[string]interface{}{"body": `<script>alert("xss")</script>`},
	}, nil)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if !event.IsBlocked() || event.ID != "evt_block" {
		t.Fatalf("event = %+v", event)
	}
	if event.Decision == nil || event.Decision.Reason != "xss" {
		t.Fatalf("decision = %+v", event.Decision)
	}
}

func TestContract_MissingTypeRejectedClientSide(t *testing.T) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client := newContractClient(t, srv)

	_, err := client.Ingest(map[string]interface{}{
		"user_id": "u", "client_ip": "203.0.113.7",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "event.type") {
		t.Fatalf("want event.type error, got %v", err)
	}
	if strict.ingestCalls != 0 {
		t.Fatalf("invalid event reached the server (%d calls)", strict.ingestCalls)
	}
}

func TestContract_MissingIPRejectedClientSide(t *testing.T) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client := newContractClient(t, srv)

	_, err := client.Ingest(map[string]interface{}{"event_type": "login"}, nil)
	if err == nil || !strings.Contains(err.Error(), "actor.ip") {
		t.Fatalf("want actor.ip error, got %v", err)
	}
	if strict.ingestCalls != 0 {
		t.Fatalf("invalid event reached the server")
	}
}

func TestContract_BatchUsesV2(t *testing.T) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client := newContractClient(t, srv)

	events, err := client.IngestBatch([]map[string]interface{}{
		{"event_type": "login", "user_id": "a", "client_ip": "203.0.113.7"},
		{"event_type": "login", "user_id": "b", "client_ip": "203.0.113.7"},
	}, nil)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if len(events) != 2 || events[0].ID != "evt_0" {
		t.Fatalf("events = %+v", events)
	}
}

func TestContract_ConstructionDoesNotBlockOnSlowGateway(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	defer close(release)

	start := time.Now()
	client, err := argos.NewClient("k",
		argos.WithBaseURL(srv.URL),
		argos.WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
		argos.WithFlushInterval(0),
		argos.WithTimeout(2*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	_ = client.Close()
	if elapsed > 200*time.Millisecond {
		t.Fatalf("NewClient blocked for %v", elapsed)
	}
}
