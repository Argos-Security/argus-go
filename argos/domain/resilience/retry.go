package resilience

import (
	"math"
	"math/rand"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
)

// RetryConfig configures retry behaviour. Kept as a separate struct so
// the calculator stays decoupled from the SDK-wide Config.
type RetryConfig struct {
	Strategy   configuration.RetryStrategy
	BaseDelay  time.Duration
	MaxDelay   time.Duration
	Jitter     bool
	MaxRetries int
}

// RetryCalculator computes delays for retry attempts. Pure — no I/O.
type RetryCalculator struct {
	cfg RetryConfig
}

func NewRetryCalculator(cfg RetryConfig) *RetryCalculator {
	if cfg.BaseDelay == 0 {
		cfg.BaseDelay = 500 * time.Millisecond
	}
	if cfg.MaxDelay == 0 {
		cfg.MaxDelay = 30 * time.Second
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	return &RetryCalculator{cfg: cfg}
}

func (rc *RetryCalculator) CalculateDelay(attempt int) time.Duration {
	var d time.Duration
	switch rc.cfg.Strategy {
	case configuration.RetryStrategyLinear:
		d = rc.cfg.BaseDelay * time.Duration(attempt)
	case configuration.RetryStrategyExponential:
		d = rc.cfg.BaseDelay * time.Duration(math.Pow(2, float64(attempt-1)))
	default:
		d = rc.cfg.BaseDelay
	}
	if d > rc.cfg.MaxDelay {
		d = rc.cfg.MaxDelay
	}
	if rc.cfg.Jitter {
		jitter := 0.5 + rand.Float64()*0.5
		d = time.Duration(float64(d) * jitter)
	}
	return d
}
