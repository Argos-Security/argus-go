package composition

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type stubTransport struct {
	mu       sync.Mutex
	requests []outbound.TransportRequest
	blocked  bool
	block    bool
	fail     bool
}

func (s *stubTransport) Send(req outbound.TransportRequest) (*outbound.TransportResponse, error) {
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.mu.Unlock()
	if s.fail {
		return nil, fmt.Errorf("boom")
	}
	switch req.Endpoint {
	case "/api/v1/ingest":
		if s.block {
			return &outbound.TransportResponse{Status: 403, Body: []byte(`{"verdict":"BLOCK","event_id":"e1","reason":"xss"}`)}, nil
		}
		return &outbound.TransportResponse{Status: 200, Body: []byte(`{"verdict":"ALLOW","event_id":"e1"}`)}, nil
	case "/api/v1/ingest/batch":
		n := 1
		if body, ok := req.Body.(map[string]interface{}); ok {
			if events, ok := body["events"].([]map[string]interface{}); ok {
				n = len(events)
			} else if events, ok := body["events"].([]interface{}); ok {
				n = len(events)
			}
		}
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("e%d", i)
		}
		b, _ := json.Marshal(map[string]interface{}{"event_ids": ids})
		return &outbound.TransportResponse{Status: 200, Body: b}, nil
	case "/api/v1/admin/blocklist/ip/check", "/api/v1/admin/blocklist/user/check":
		b, _ := json.Marshal(map[string]interface{}{"blocked": s.blocked, "reason": "test"})
		return &outbound.TransportResponse{Status: 200, Body: b}, nil
	default:
		return &outbound.TransportResponse{Status: 200, Body: []byte(`{}`)}, nil
	}
}

func (s *stubTransport) calls(endpoint string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if r.Endpoint == endpoint {
			n++
		}
	}
	return n
}

type emptySpec struct{}

func (emptySpec) Fetch() ([]byte, error) { return nil, nil }

func newTestClient(t *testing.T, stub *stubTransport, mutate func(*configuration.Config)) *Client {
	t.Helper()
	cfg := configuration.Defaults()
	cfg.APIKey = "secret"
	cfg.EnvironmentID = "11111111-1111-1111-1111-111111111111"
	cfg.FlushInterval = 0
	cfg.MaxRetries = 0
	cfg.HTTPClient = nil
	if mutate != nil {
		mutate(&cfg)
	}
	return NewClient(&cfg, Ports{
		Transport:   stub,
		SpecSource:  emptySpec{},
		Diagnostics: outbound.NullDiagnostics{},
	})
}

func TestComposition_IngestNormalizesFlatEvent(t *testing.T) {
	stub := &stubTransport{}
	client := newTestClient(t, stub, nil)
	defer client.Close()

	_, err := client.Ingest(map[string]interface{}{
		"event_type": "login", "user_id": "u", "client_ip": "203.0.113.7",
	}, nil)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	stub.mu.Lock()
	last := stub.requests[len(stub.requests)-1]
	stub.mu.Unlock()
	p := last.Body.(map[string]interface{})["payload"].(map[string]interface{})
	if p["schema_version"] != 2 {
		t.Fatalf("payload = %#v", p)
	}
}

func TestComposition_QueueChunksByBatchSize(t *testing.T) {
	stub := &stubTransport{}
	client := newTestClient(t, stub, func(c *configuration.Config) { c.BatchSize = 2 })
	for i := 0; i < 5; i++ {
		client.QueueEvent(map[string]interface{}{
			"event_type": "e", "user_id": fmt.Sprint(i), "client_ip": "203.0.113.7",
		}, nil)
	}
	events, err := client.FlushQueue()
	if err != nil {
		t.Fatalf("FlushQueue: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("events = %d", len(events))
	}
	if got := stub.calls("/api/v1/ingest/batch"); got != 2 {
		t.Fatalf("batch calls = %d, want 2", got)
	}
	if got := stub.calls("/api/v1/ingest"); got != 1 {
		t.Fatalf("single calls = %d, want 1", got)
	}
}

func TestComposition_CloseFlushesAndIsIdempotent(t *testing.T) {
	stub := &stubTransport{}
	client := newTestClient(t, stub, nil)
	client.QueueEvent(map[string]interface{}{
		"event_type": "e", "client_ip": "203.0.113.7",
	}, nil)
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if stub.calls("/api/v1/ingest") != 1 {
		t.Fatalf("queued event was not flushed")
	}
}

func TestComposition_CacheServesRepeatedChecks(t *testing.T) {
	stub := &stubTransport{blocked: true}
	client := newTestClient(t, stub, nil)
	defer client.Close()

	for i := 0; i < 3; i++ {
		blocked, reason, err := client.IsBlocked("1.2.3.4")
		if err != nil || !blocked || reason != "test" {
			t.Fatalf("IsBlocked = %v %q %v", blocked, reason, err)
		}
	}
	if got := stub.calls("/api/v1/admin/blocklist/ip/check"); got != 1 {
		t.Fatalf("check calls = %d, want 1", got)
	}
}

func TestComposition_BlockUpdatesCacheAndUnblockClears(t *testing.T) {
	stub := &stubTransport{}
	client := newTestClient(t, stub, nil)
	defer client.Close()

	if _, err := client.BlockIP("1.2.3.4", client.EnvironmentID(), "spam"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	blocked, _, err := client.IsBlocked("1.2.3.4")
	if err != nil || !blocked {
		t.Fatalf("cache not updated: %v %v", blocked, err)
	}
	if err := client.Unblock("b1"); err != nil {
		t.Fatalf("Unblock: %v", err)
	}
	// After clearing, the next check hits the (unblocked) stub backend.
	blocked, _, err = client.IsBlocked("1.2.3.4")
	if err != nil || blocked {
		t.Fatalf("cache not cleared: %v %v", blocked, err)
	}
}

func TestComposition_AutoBlockUpdatesCache(t *testing.T) {
	stub := &stubTransport{block: true}
	client := newTestClient(t, stub, func(c *configuration.Config) {
		c.AutoBlockOnBlock = true
		c.AutoBlockTTL = time.Hour
	})
	defer client.Close()
	_, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request", "method": "POST", "path": "/x",
		"client_ip": "203.0.113.9",
	}, nil)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	blocked, _, err := client.IsBlocked("203.0.113.9")
	if err != nil || !blocked {
		t.Fatalf("cache not updated: %v %v", blocked, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && stub.calls("/api/v1/admin/blocklist") == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if stub.calls("/api/v1/admin/blocklist") == 0 {
		t.Fatal("remote auto-block was not posted")
	}
}

func TestComposition_QueueRetriesFailedFlush(t *testing.T) {
	stub := &stubTransport{fail: true}
	client := newTestClient(t, stub, func(c *configuration.Config) { c.BatchSize = 2 })
	client.QueueEvent(map[string]interface{}{"event_type": "e", "client_ip": "203.0.113.7"}, nil)
	if _, err := client.FlushQueue(); err == nil {
		t.Fatal("expected flush error")
	}
	stub.fail = false
	events, err := client.FlushQueue()
	if err != nil || len(events) != 1 {
		t.Fatalf("retry = %d events, err=%v", len(events), err)
	}
}
