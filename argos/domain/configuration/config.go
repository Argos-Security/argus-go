// Package configuration holds the SDK config struct. Pure data — no I/O.
package configuration

import (
	"net/http"
	"time"

	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// RetryStrategy defines how to calculate retry delays.
type RetryStrategy string

const (
	RetryStrategyNone        RetryStrategy = "none"
	RetryStrategyLinear      RetryStrategy = "linear"
	RetryStrategyExponential RetryStrategy = "exponential"
)

// Config for the Argos client.
type Config struct {
	APIKey  string
	BaseURL string

	Timeout    time.Duration
	MaxRetries int

	RetryStrategy  RetryStrategy
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	RetryJitter    bool

	CircuitBreakerThreshold int
	CircuitBreakerTimeout   time.Duration

	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration

	HTTPClient       *http.Client
	UserAgent        string
	Diagnostics      outbound.Diagnostics
	AutoBlockOnBlock bool
	AutoBlockTTL     time.Duration
	TrustedProxies   []string
	EnvironmentID    string
	BlockCacheTTL    time.Duration
	SpecCacheTTL     time.Duration
}

// Defaults returns a Config populated with sensible defaults.
func Defaults() Config {
	return Config{
		BaseURL:                 "https://api.argossecops.com",
		Timeout:                 30 * time.Second,
		MaxRetries:              3,
		RetryStrategy:           RetryStrategyExponential,
		RetryBaseDelay:          500 * time.Millisecond,
		RetryMaxDelay:           30 * time.Second,
		RetryJitter:             true,
		CircuitBreakerThreshold: 5,
		CircuitBreakerTimeout:   60 * time.Second,
		QueueSize:               1000,
		BatchSize:               50,
		FlushInterval:           5 * time.Second,
		AutoBlockOnBlock:        false,
		AutoBlockTTL:            1 * time.Hour,
		BlockCacheTTL:           60 * time.Second,
		SpecCacheTTL:            1 * time.Hour,
	}
}
