/*
argos Core - Circuit Breaker

Package core provides resilience components for the argos SDK.
*/
package core

import (
	"fmt"
	"sync"
	"time"
)

// CircuitBreakerConfig configures the circuit breaker behavior
type CircuitBreakerConfig struct {
	Threshold int           // Number of failures before circuit opens
	Timeout   time.Duration // Time before attempting to reset
}

// CircuitOpenError is returned when the circuit breaker is open
type CircuitOpenError struct {
	Message string
}

func (e *CircuitOpenError) Error() string {
	if e.Message == "" {
		return "Circuit breaker is open"
	}
	return e.Message
}

// CircuitBreaker prevents cascade failures by tracking failures and opening the circuit
type CircuitBreaker struct {
	config         CircuitBreakerConfig
	failureCount  int
	lastFailureTime time.Time
	circuitOpen  bool
	mu           sync.RWMutex
}

// NewCircuitBreaker creates a new circuit breaker
func NewCircuitBreaker(config CircuitBreakerConfig) *CircuitBreaker {
	if config.Threshold == 0 {
		config.Threshold = 5
	}
	if config.Timeout == 0 {
		config.Timeout = 60 * time.Second
	}
	return &CircuitBreaker{
		config: config,
	}
}

// IsOpen checks if the circuit breaker is open
func (cb *CircuitBreaker) IsOpen() bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	if !cb.circuitOpen {
		return false
	}

	elapsed := time.Since(cb.lastFailureTime)
	if elapsed > cb.config.Timeout {
		fmt.Println("[argos] Circuit breaker: attempting reset")
		cb.circuitOpen = false
		cb.failureCount = 0
		return false
	}

	return true
}

// RecordSuccess records a successful request
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failureCount = 0
	cb.circuitOpen = false
}

// RecordFailure records a failed request
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failureCount++
	cb.lastFailureTime = time.Now()

	if cb.failureCount >= cb.config.Threshold {
		cb.circuitOpen = true
		fmt.Printf("[argos] Circuit breaker opened after %d failures\n", cb.failureCount)
	}
}

// FailureCount returns the current failure count
func (cb *CircuitBreaker) FailureCount() int {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return cb.failureCount
}

// Reset resets the circuit breaker
func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failureCount = 0
	cb.circuitOpen = false
	cb.lastFailureTime = time.Time{}
}