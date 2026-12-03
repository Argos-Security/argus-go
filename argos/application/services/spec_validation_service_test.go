package services

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// ─── Stub ports ────────────────────────────────────────────────────────

type stubSpecSource struct {
	mu        sync.Mutex
	callCount int
	body      []byte
}

func (s *stubSpecSource) Fetch() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callCount++
	return s.body, nil
}
func (s *stubSpecSource) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.callCount
}

type stubClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stubClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *stubClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// ─── Mini OpenAPI spec ─────────────────────────────────────────────────

func miniSpec() []byte {
	doc := map[string]interface{}{
		"openapi": "3.0.0",
		"info":    map[string]interface{}{"title": "test", "version": "1"},
		"paths": map[string]interface{}{
			"/api/todos": map[string]interface{}{
				"get": map[string]interface{}{"responses": map[string]interface{}{"200": map[string]interface{}{"description": "ok"}}},
				"post": map[string]interface{}{
					"requestBody": map[string]interface{}{
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{"type": "object"},
							},
						},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "ok"}},
				},
			},
			"/api/todos/{id}": map[string]interface{}{
				"patch": map[string]interface{}{
					"parameters": []interface{}{
						map[string]interface{}{
							"name":     "id",
							"in":       "path",
							"required": true,
							"schema":   map[string]interface{}{"type": "integer"},
						},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "ok"}},
				},
			},
		},
	}
	bs, _ := json.Marshal(doc)
	return bs
}

// ─── Tests ─────────────────────────────────────────────────────────────

func TestInitialize_LoadsSpec(t *testing.T) {
	src := &stubSpecSource{body: miniSpec()}
	clock := &stubClock{t: time.Now()}
	svc := NewSpecValidationService(src, clock, outbound.NullDiagnostics{}, time.Hour)
	if err := svc.Initialize(); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if !svc.IsLoaded() {
		t.Fatal("expected spec to be loaded")
	}
	if svc.PathCount() != 2 {
		t.Errorf("expected 2 paths, got %d", svc.PathCount())
	}
}

func TestInitialize_SwallowsErrors(t *testing.T) {
	src := &stubSpecSource{body: nil} // empty → "fetched empty openapi spec"
	svc := NewSpecValidationService(src, &stubClock{t: time.Now()}, outbound.NullDiagnostics{}, time.Hour)
	_ = svc.Initialize()
	if svc.IsLoaded() {
		t.Fatal("expected spec to remain unloaded")
	}
}

func TestValidate_HappyPath(t *testing.T) {
	src := &stubSpecSource{body: miniSpec()}
	svc := NewSpecValidationService(src, &stubClock{t: time.Now()}, outbound.NullDiagnostics{}, time.Hour)
	_ = svc.Initialize()
	r, err := svc.Validate("GET", "/api/todos", nil, nil, nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !r.Valid || !r.RouteMatched || r.MatchedPath != "/api/todos" {
		t.Errorf("expected valid happy path, got %+v", r)
	}
}

func TestValidate_UnknownRoute(t *testing.T) {
	src := &stubSpecSource{body: miniSpec()}
	svc := NewSpecValidationService(src, &stubClock{t: time.Now()}, outbound.NullDiagnostics{}, time.Hour)
	_ = svc.Initialize()
	r, _ := svc.Validate("GET", "/no/such/route", nil, nil, nil)
	if r.Valid || r.RouteMatched {
		t.Errorf("expected unknown-route, got %+v", r)
	}
	if len(r.Violations) == 0 || r.Violations[0].Type != "UNKNOWN_ROUTE" {
		t.Errorf("expected UNKNOWN_ROUTE violation, got %+v", r.Violations)
	}
	if r.Violations[0].Severity != 80 {
		t.Errorf("expected severity 80, got %d", r.Violations[0].Severity)
	}
}

func TestCache_RefreshesAfterTTL(t *testing.T) {
	src := &stubSpecSource{body: miniSpec()}
	clock := &stubClock{t: time.Now()}
	svc := NewSpecValidationService(src, clock, outbound.NullDiagnostics{}, 30*time.Minute)

	_ = svc.Initialize()
	if src.Calls() != 1 {
		t.Errorf("expected 1 fetch, got %d", src.Calls())
	}
	// Still inside TTL → no extra fetch.
	_, _ = svc.Validate("GET", "/api/todos", nil, nil, nil)
	if src.Calls() != 1 {
		t.Errorf("expected still 1 fetch, got %d", src.Calls())
	}
	// Jump past TTL → refresh runs in the background, not on the caller.
	clock.Advance(time.Hour)
	_, _ = svc.Validate("GET", "/api/todos", nil, nil, nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && src.Calls() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if src.Calls() != 2 {
		t.Errorf("expected 2 fetches after TTL, got %d", src.Calls())
	}
}
