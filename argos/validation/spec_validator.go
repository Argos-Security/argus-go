package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

type SpecValidator struct {
	baseURL     string
	apiKey      string
	client      *http.Client
	mu          sync.RWMutex
	router      routers.Router
	spec        *openapi3.T
	lastFetch   time.Time
	ttl         time.Duration
}

// IsLoaded reports whether the OpenAPI spec has been successfully fetched.
func (v *SpecValidator) IsLoaded() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.router != nil && v.spec != nil
}

// LastFetch returns the timestamp of the most recent successful spec fetch
// (zero value when never fetched).
func (v *SpecValidator) LastFetch() time.Time {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.lastFetch
}

// TTL returns the cache TTL for the spec.
func (v *SpecValidator) TTL() time.Duration {
	return v.ttl
}

// PathCount returns the number of distinct paths in the cached spec.
func (v *SpecValidator) PathCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.spec == nil {
		return 0
	}
	return len(v.spec.Paths.Map())
}

func NewSpecValidator(baseURL, apiKey string, client *http.Client) *SpecValidator {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &SpecValidator{
		baseURL:   baseURL,
		apiKey:    apiKey,
		client:    client,
		ttl:       1 * time.Hour, // default TTL is 1 hour
	}
}

func (v *SpecValidator) Initialize() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	return v.fetchAndLoad()
}

func (v *SpecValidator) fetchAndLoad() error {
	url := v.baseURL + "/api/v1/spec"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", v.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch spec: status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var data struct {
		Spec string `json:"spec"`
	}
	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return err
	}

	if data.Spec == "" {
		return fmt.Errorf("fetched empty openapi spec")
	}

	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData([]byte(data.Spec))
	if err != nil {
		return fmt.Errorf("failed to parse spec: %w", err)
	}

	if err := doc.Validate(context.Background()); err != nil {
		return fmt.Errorf("invalid spec: %w", err)
	}

	// Clear servers to avoid strict host/scheme matching requirements
	doc.Servers = nil

	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		return fmt.Errorf("failed to create router: %w", err)
	}

	v.spec = doc
	v.router = router
	v.lastFetch = time.Now()
	log.Printf("[Argos-SDK] OpenAPI spec fetched and loaded successfully (%d paths)", len(doc.Paths.Map()))
	return nil
}

func (v *SpecValidator) ensureFresh() {
	v.mu.RLock()
	needRefresh := time.Since(v.lastFetch) > v.ttl || v.router == nil
	v.mu.RUnlock()

	if needRefresh {
		v.mu.Lock()
		defer v.mu.Unlock()
		// Double check under lock
		if time.Since(v.lastFetch) > v.ttl || v.router == nil {
			if err := v.fetchAndLoad(); err != nil {
				log.Printf("[Argos-SDK] Background spec refresh failed: %v", err)
				// Set lastFetch to now so we don't spam requests immediately on failure
				v.lastFetch = time.Now().Add(-v.ttl + 5*time.Minute)
			}
		}
	}
}

type SDKValidationViolation struct {
	Type     string `json:"type"`
	Field    string `json:"field"`
	Message  string `json:"message"`
	Severity int    `json:"severity"`
}

type SDKValidationResult struct {
	Valid        bool                      `json:"valid"`
	RouteMatched bool                      `json:"route_matched"`
	MatchedPath  string                    `json:"matched_path"`
	Violations   []SDKValidationViolation  `json:"violations"`
}

func (v *SpecValidator) Validate(method, path string, headers http.Header, query map[string][]string, body []byte) (*SDKValidationResult, error) {
	v.ensureFresh()

	v.mu.RLock()
	router := v.router
	v.mu.RUnlock()

	if router == nil {
		return nil, fmt.Errorf("validator spec router is not loaded")
	}

	result := &SDKValidationResult{
		Valid: true,
	}

	// Create dummy request
	req, err := http.NewRequest(method, path, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	q := req.URL.Query()
	for k, vs := range query {
		for _, val := range vs {
			q.Add(k, val)
		}
	}
	req.URL.RawQuery = q.Encode()

	route, pathParams, err := router.FindRoute(req)
	if err != nil {
		result.Valid = false
		result.RouteMatched = false
		result.Violations = append(result.Violations, SDKValidationViolation{
			Type:     "UNKNOWN_ROUTE",
			Message:  "No route matched in spec",
			Severity: 80,
		})
		return result, nil
	}

	result.RouteMatched = true
	result.MatchedPath = route.Path

	validationInput := &openapi3filter.RequestValidationInput{
		Request:    req,
		PathParams: pathParams,
		Route:      route,
	}

	ctx := context.Background()
	if err := openapi3filter.ValidateRequest(ctx, validationInput); err != nil {
		result.Valid = false
		if reqErr, ok := err.(*openapi3filter.RequestError); ok {
			if schemaErr, ok := reqErr.Err.(*openapi3.SchemaError); ok {
				result.Violations = append(result.Violations, SDKValidationViolation{
					Type:     "INVALID_BODY",
					Field:    strings.Join(schemaErr.JSONPointer(), "."),
					Message:  schemaErr.Error(),
					Severity: 50,
				})
			} else {
				result.Violations = append(result.Violations, SDKValidationViolation{
					Type:     "INVALID_BODY",
					Message:  reqErr.Error(),
					Severity: 40,
				})
			}
		} else if securityErr, ok := err.(*openapi3filter.SecurityRequirementsError); ok {
			result.Violations = append(result.Violations, SDKValidationViolation{
				Type:     "MISSING_PARAM",
				Message:  securityErr.Error(),
				Severity: 60,
			})
		} else {
			result.Violations = append(result.Violations, SDKValidationViolation{
				Type:     "TYPE_MISMATCH",
				Message:  err.Error(),
				Severity: 30,
			})
		}
	}

	return result, nil
}
