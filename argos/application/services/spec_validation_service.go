package services

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"gitlab.com/argossecops/argos-go/argos/domain/validation"
	"gitlab.com/argossecops/argos-go/argos/ports/outbound"
)

// SpecValidationService owns the cached OpenAPI document + delegates
// pure validation to [[validation.OpenApiValidator]]. Fails open.
type SpecValidationService struct {
	source outbound.SpecSource
	clock  outbound.Clock
	diag   outbound.Diagnostics
	ttl    time.Duration

	mu        sync.RWMutex
	spec      *validation.OpenApiSpec
	validator validation.OpenApiValidator
	lastFetch time.Time
}

// NewSpecValidationService returns a service backed by the given outbound ports.
func NewSpecValidationService(
	source outbound.SpecSource,
	clock outbound.Clock,
	diag outbound.Diagnostics,
	ttl time.Duration,
) *SpecValidationService {
	if clock == nil {
		clock = outbound.SystemClock{}
	}
	if diag == nil {
		diag = outbound.LogDiagnostics{}
	}
	if ttl == 0 {
		ttl = time.Hour
	}
	return &SpecValidationService{source: source, clock: clock, diag: diag, ttl: ttl}
}

// Initialize eagerly fetches the spec. Errors are logged + swallowed.
func (s *SpecValidationService) Initialize() error {
	if err := s.fetchAndLoad(); err != nil {
		s.diag.Warnf("Spec validator will retry/initialize on demand: %v", err)
		return err
	}
	return nil
}

// IsLoaded reports whether the spec is currently cached.
func (s *SpecValidationService) IsLoaded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.spec != nil
}

// PathCount returns the number of paths in the cached spec.
func (s *SpecValidationService) PathCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.spec.PathCount()
}

// LastFetch returns the last successful fetch time (or zero value).
func (s *SpecValidationService) LastFetch() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastFetch
}

// TTL returns the cache TTL.
func (s *SpecValidationService) TTL() time.Duration { return s.ttl }

// Validate validates one request. Returns (nil, nil) when no spec is loaded.
func (s *SpecValidationService) Validate(
	method, path string,
	headers http.Header,
	query map[string][]string,
	body []byte,
) (*validation.SdkValidationResult, error) {
	s.ensureFresh()
	s.mu.RLock()
	spec := s.spec
	s.mu.RUnlock()
	if spec == nil {
		return nil, fmt.Errorf("validator spec is not loaded")
	}
	return s.validator.Validate(spec, method, path, headers, query, body)
}

func (s *SpecValidationService) ensureFresh() {
	s.mu.RLock()
	stale := s.spec == nil || s.clock.Now().Sub(s.lastFetch) > s.ttl
	s.mu.RUnlock()
	if !stale {
		return
	}
	if err := s.fetchAndLoad(); err != nil {
		s.diag.Warnf("Background spec refresh failed: %v", err)
		// Push lastFetch forward so we don't hammer the gateway after failure.
		s.mu.Lock()
		s.lastFetch = s.clock.Now().Add(-s.ttl + 5*time.Minute)
		s.mu.Unlock()
	}
}

func (s *SpecValidationService) fetchAndLoad() error {
	raw, err := s.source.Fetch()
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("fetched empty openapi spec")
	}
	parsed, err := validation.ParseSpec(raw)
	if err != nil {
		return err
	}
	if parsed == nil {
		return fmt.Errorf("fetched empty openapi spec")
	}
	s.mu.Lock()
	s.spec = parsed
	s.lastFetch = s.clock.Now()
	s.mu.Unlock()
	s.diag.Infof("OpenAPI spec loaded (%d paths)", parsed.PathCount())
	return nil
}
