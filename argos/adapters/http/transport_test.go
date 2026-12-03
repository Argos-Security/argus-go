package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/errors"
	"github.com/Argos-Security/argus-go/argos/domain/resilience"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

func newTestTransport(baseURL string, breaker *resilience.CircuitBreaker) *HTTPTransport {
	cfg := configuration.Defaults()
	cfg.BaseURL = baseURL
	cfg.APIKey = "secret"
	cfg.MaxRetries = 2
	cfg.RetryBaseDelay = time.Millisecond
	cfg.RetryJitter = false
	return NewHTTPTransport(&cfg, nil, breaker, func() string { return "env-1" })
}

func TestTransportHeadersAndSuccess(t *testing.T) {
	var got http.Header
	var body map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	tr := newTestTransport(srv.URL, resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{}))
	res, err := tr.Send(outbound.TransportRequest{
		Method: "POST", Endpoint: "/api/v1/ingest",
		Body: map[string]interface{}{"a": 1},
	})
	if err != nil || res.Status != 200 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if got.Get("X-API-Key") != "secret" {
		t.Errorf("missing X-API-Key")
	}
	if got.Get("X-Environment-ID") != "env-1" {
		t.Errorf("missing X-Environment-ID")
	}
	if got.Get("Authorization") != "" {
		t.Errorf("must not use Authorization")
	}
	if body["a"].(float64) != 1 {
		t.Errorf("body = %#v", body)
	}
}

func TestTransportRetries5xxThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	tr := newTestTransport(srv.URL, resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{}))
	res, err := tr.Send(outbound.TransportRequest{Method: "GET", Endpoint: "/x"})
	if err != nil || res.Status != 200 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestTransportDoesNotRetry4xx(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(401)
	}))
	defer srv.Close()

	tr := newTestTransport(srv.URL, resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{}))
	res, _ := tr.Send(outbound.TransportRequest{Method: "GET", Endpoint: "/x"})
	if res.Status != 401 || calls != 1 {
		t.Fatalf("status=%d calls=%d", res.Status, calls)
	}
}

func TestTransport429RetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "12")
		w.WriteHeader(429)
	}))
	defer srv.Close()

	tr := newTestTransport(srv.URL, resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{}))
	res, _ := tr.Send(outbound.TransportRequest{Method: "GET", Endpoint: "/x"})
	if res.RetryAfterSecs != 12 {
		t.Fatalf("retry-after = %v", res.RetryAfterSecs)
	}
}

func TestTransportBreakerStopsRequests(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	breaker := resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{Threshold: 1})
	breaker.RecordFailure()
	tr := newTestTransport(srv.URL, breaker)
	_, err := tr.Send(outbound.TransportRequest{Method: "GET", Endpoint: "/x"})
	if _, ok := err.(*errors.ArgosCircuitOpenError); !ok {
		t.Fatalf("want circuit-open error, got %v", err)
	}
	if calls != 0 {
		t.Fatalf("request reached server")
	}
}
