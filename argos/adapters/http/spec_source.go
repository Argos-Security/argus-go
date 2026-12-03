package http

import (
	"encoding/json"
	"fmt"

	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// HTTPSpecSource is the default outbound `SpecSource` — fetches OpenAPI
// from `GET /api/v1/spec` via the shared transport.
type HTTPSpecSource struct {
	transport outbound.Transport
}

func NewHTTPSpecSource(t outbound.Transport) *HTTPSpecSource {
	return &HTTPSpecSource{transport: t}
}

func (s *HTTPSpecSource) Fetch() ([]byte, error) {
	res, err := s.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: "/api/v1/spec",
	})
	if err != nil {
		return nil, err
	}
	if !res.IsSuccess() {
		return nil, fmt.Errorf("failed to fetch spec: status %d", res.Status)
	}
	var envelope struct {
		Spec interface{} `json:"spec"`
	}
	if err := json.Unmarshal(res.Body, &envelope); err != nil {
		return nil, fmt.Errorf("failed to parse spec envelope: %w", err)
	}
	switch v := envelope.Spec.(type) {
	case string:
		if v == "" {
			return nil, nil // signal "no spec available"
		}
		return []byte(v), nil
	case nil:
		return nil, nil
	default:
		// re-encode embedded JSON object/array
		return json.Marshal(v)
	}
}
