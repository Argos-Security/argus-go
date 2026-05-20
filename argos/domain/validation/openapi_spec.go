package validation

import (
	"context"
	"fmt"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// OpenApiSpec is a parsed OpenAPI document + its router. Built once via
// [[ParseSpec]] from the raw envelope returned by the gateway.
type OpenApiSpec struct {
	Doc    *openapi3.T
	Router routers.Router
}

// PathCount returns the number of distinct paths in the document.
func (s *OpenApiSpec) PathCount() int {
	if s == nil || s.Doc == nil {
		return 0
	}
	return len(s.Doc.Paths.Map())
}

// ParseSpec parses raw OpenAPI document bytes into a usable [[OpenApiSpec]].
// Returns (nil, nil) for empty input (callers treat that as "no spec available").
func ParseSpec(raw []byte) (*OpenApiSpec, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse spec: %w", err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		return nil, fmt.Errorf("invalid spec: %w", err)
	}
	// Clear servers to avoid strict host/scheme matching.
	doc.Servers = nil

	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to create router: %w", err)
	}
	return &OpenApiSpec{Doc: doc, Router: router}, nil
}
