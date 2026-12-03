// Package services holds application-layer services that compose ports
// (response interpreter, spec validation service).
package services

import (
	"encoding/json"
	"fmt"

	"github.com/Argos-Security/argus-go/argos/domain/errors"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// ResponseInterpreter centralises wire-format quirks (verdict-bearing
// 403s, 401 auth, 429 rate-limit, 5xx server errors).
type ResponseInterpreter struct{}

// InterpretIngest treats a 403 on /ingest as a BLOCK verdict — surfaces
// the body to the caller so it can be normalised as an Event.
func (ResponseInterpreter) InterpretIngest(res *outbound.TransportResponse) ([]byte, error) {
	if res.IsSuccess() || res.Status == 403 {
		return res.Body, nil
	}
	return nil, mapError(res)
}

// Interpret returns the body on 2xx, or raises the right typed error.
func (ResponseInterpreter) Interpret(res *outbound.TransportResponse) ([]byte, error) {
	if res.IsSuccess() {
		return res.Body, nil
	}
	return nil, mapError(res)
}

// ParseJSON parses the body into the given target.
func ParseJSON(body []byte, v interface{}) error {
	if len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, v)
}

func mapError(res *outbound.TransportResponse) error {
	body := string(res.Body)
	switch res.Status {
	case 401:
		return errors.NewAuthenticationError("Invalid API key", 401, body)
	case 429:
		retryAfter := res.RetryAfterSecs
		if retryAfter == 0 {
			retryAfter = 60
		}
		return errors.NewRateLimitError("Rate limit exceeded", 429, body, retryAfter)
	}
	if res.Status >= 500 {
		return &errors.ArgosAPIError{
			Message:    fmt.Sprintf("Server error: %d", res.Status),
			StatusCode: res.Status,
			Response:   body,
		}
	}
	return &errors.ArgosAPIError{
		Message:    fmt.Sprintf("API error: %d", res.Status),
		StatusCode: res.Status,
		Response:   body,
	}
}
