// Package http is the default outbound transport adapter.
package http

import (
	"bytes"
	"encoding/json"
	stdErrors "errors"
	"fmt"
	"io"
	"net"
	stdHttp "net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/errors"
	"github.com/Argos-Security/argus-go/argos/domain/resilience"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// HTTPTransport wraps net/http with retry + breaker + SDK headers.
type HTTPTransport struct {
	cfg     *configuration.Config
	client  *stdHttp.Client
	breaker *resilience.CircuitBreaker
	retry   *resilience.RetryCalculator
	envID   func() string
}

func NewHTTPTransport(
	cfg *configuration.Config,
	client *stdHttp.Client,
	breaker *resilience.CircuitBreaker,
	envID func() string,
) *HTTPTransport {
	if client == nil {
		client = &stdHttp.Client{Timeout: cfg.Timeout}
	}
	retry := resilience.NewRetryCalculator(resilience.RetryConfig{
		Strategy:   cfg.RetryStrategy,
		BaseDelay:  cfg.RetryBaseDelay,
		MaxDelay:   cfg.RetryMaxDelay,
		Jitter:     cfg.RetryJitter,
		MaxRetries: cfg.MaxRetries,
	})
	return &HTTPTransport{cfg: cfg, client: client, breaker: breaker, retry: retry, envID: envID}
}

func (t *HTTPTransport) Send(req outbound.TransportRequest) (*outbound.TransportResponse, error) {
	if t.breaker.IsOpen() {
		return nil, errors.NewCircuitOpenError("Circuit breaker is open. Too many recent failures.")
	}

	u, err := url.Parse(t.cfg.BaseURL + req.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}
	if len(req.Query) > 0 {
		q := u.Query()
		for k, v := range req.Query {
			q.Add(k, v)
		}
		u.RawQuery = q.Encode()
	}

	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, err = json.Marshal(req.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal body: %w", err)
		}
	}

	var lastErr error
	for attempt := 0; attempt <= t.cfg.MaxRetries; attempt++ {
		var rdr io.Reader
		if bodyBytes != nil {
			rdr = bytes.NewReader(bodyBytes)
		}
		hreq, err := stdHttp.NewRequest(req.Method, u.String(), rdr)
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}
		t.applyHeaders(hreq, req.ExtraHeaders)

		resp, err := t.client.Do(hreq)
		if err != nil {
			lastErr = fmt.Errorf("request failed: %w", err)
			var ne *net.OpError
			if stdErrors.As(err, &ne) {
				lastErr = errors.NewTimeoutError(err.Error())
			}
			if attempt < t.cfg.MaxRetries {
				time.Sleep(t.retry.CalculateDelay(attempt + 1))
				continue
			}
			t.breaker.RecordFailure()
			return nil, lastErr
		}

		responseBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("failed to read response: %w", readErr)
		}

		out := &outbound.TransportResponse{Status: resp.StatusCode, Body: responseBody}
		if resp.StatusCode == 429 {
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if v, perr := strconv.ParseFloat(ra, 64); perr == nil {
					out.RetryAfterSecs = v
				}
			}
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			t.breaker.RecordSuccess()
			return out, nil
		}
		// 5xx retries; 4xx flows through.
		if resp.StatusCode >= 500 && attempt < t.cfg.MaxRetries {
			time.Sleep(t.retry.CalculateDelay(attempt + 1))
			continue
		}
		if resp.StatusCode >= 500 {
			t.breaker.RecordFailure()
		}
		return out, nil
	}
	return nil, lastErr
}

func (t *HTTPTransport) applyHeaders(req *stdHttp.Request, extra map[string]string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", t.cfg.APIKey)
	ua := t.cfg.UserAgent
	if ua == "" {
		ua = "argos-Go-SDK/dev"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-Argos-Schema-Version", "2")
	if eid := t.envID(); eid != "" {
		req.Header.Set("X-Environment-ID", eid)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
}
