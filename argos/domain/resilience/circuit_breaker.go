// Package resilience holds pure state machines: circuit breaker + retry math.
package resilience

import (
	"sync"
	"time"
)

// CircuitBreakerConfig configures the circuit breaker.
type CircuitBreakerConfig struct {
	Threshold int
	Timeout   time.Duration
}

// CircuitBreaker prevents cascade failures.
type CircuitBreaker struct {
	cfg             CircuitBreakerConfig
	failureCount    int
	lastFailureTime time.Time
	circuitOpen     bool
	mu              sync.Mutex
}

// NewCircuitBreaker returns a new circuit breaker.
func NewCircuitBreaker(cfg CircuitBreakerConfig) *CircuitBreaker {
	if cfg.Threshold == 0 {
		cfg.Threshold = 5
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 60 * time.Second
	}
	return &CircuitBreaker{cfg: cfg}
}

func (cb *CircuitBreaker) IsOpen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if !cb.circuitOpen {
		return false
	}
	if time.Since(cb.lastFailureTime) > cb.cfg.Timeout {
		cb.circuitOpen = false
		cb.failureCount = 0
		return false
	}
	return true
}

func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failureCount = 0
	cb.circuitOpen = false
}

func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failureCount++
	cb.lastFailureTime = time.Now()
	if cb.failureCount >= cb.cfg.Threshold {
		cb.circuitOpen = true
	}
}

func (cb *CircuitBreaker) FailureCount() int {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.failureCount
}

func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failureCount = 0
	cb.circuitOpen = false
	cb.lastFailureTime = time.Time{}
}
