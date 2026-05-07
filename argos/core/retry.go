/*
argos Core - Retry Strategy

Package core provides retry components for the argos SDK.
*/
package core

import (
	"math"
	"math/rand"
	"time"
)

// RetryStrategy defines how to calculate retry delays
type RetryStrategy string

const (
	RetryStrategyNone        RetryStrategy = "none"
	RetryStrategyLinear      RetryStrategy = "linear"
	RetryStrategyExponential RetryStrategy = "exponential"
)

// RetryConfig configures retry behavior
type RetryConfig struct {
	Strategy   RetryStrategy   // Retry strategy to use
	BaseDelay  time.Duration  // Base delay for backoff
	MaxDelay  time.Duration  // Maximum delay cap
	Jitter    bool           // Add jitter to prevent thundering herd
	MaxRetries int           // Maximum number of retries
}

// RetryCalculator calculates delays for retry attempts
type RetryCalculator struct {
	config RetryConfig
}

// NewRetryCalculator creates a new retry calculator
func NewRetryCalculator(config RetryConfig) *RetryCalculator {
	if config.BaseDelay == 0 {
		config.BaseDelay = 500 * time.Millisecond
	}
	if config.MaxDelay == 0 {
		config.MaxDelay = 30 * time.Second
	}
	if config.MaxRetries == 0 {
		config.MaxRetries = 3
	}
	return &RetryCalculator{
		config: config,
	}
}

// CalculateDelay calculates the retry delay for a given attempt
func (rc *RetryCalculator) CalculateDelay(attempt int) time.Duration {
	var delay time.Duration

	switch rc.config.Strategy {
	case RetryStrategyLinear:
		delay = rc.config.BaseDelay * time.Duration(attempt)
	case RetryStrategyExponential:
		delay = rc.config.BaseDelay * time.Duration(math.Pow(2, float64(attempt-1)))
	default:
		delay = rc.config.BaseDelay
	}

	delay = min(delay, rc.config.MaxDelay)

	if rc.config.Jitter {
		jitter := 0.5 + rand.Float64()*0.5
		delay = time.Duration(float64(delay) * jitter)
	}

	return delay
}

// CalculateDelay is a convenience function
func CalculateDelay(attempt int, strategy RetryStrategy, baseDelay, maxDelay time.Duration, jitter bool) time.Duration {
	calc := NewRetryCalculator(RetryConfig{
		Strategy:   strategy,
		BaseDelay:  baseDelay,
		MaxDelay:   maxDelay,
		Jitter:     jitter,
		MaxRetries: 3,
	})
	return calc.CalculateDelay(attempt)
}