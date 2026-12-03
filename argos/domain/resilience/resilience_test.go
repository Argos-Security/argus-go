package resilience

import (
	"testing"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
)

func TestRetryExponentialNoJitter(t *testing.T) {
	rc := NewRetryCalculator(RetryConfig{
		Strategy:  configuration.RetryStrategyExponential,
		BaseDelay: 100 * time.Millisecond, MaxDelay: 10 * time.Second, Jitter: false,
	})
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	for i, w := range want {
		if got := rc.CalculateDelay(i + 1); got != w {
			t.Errorf("attempt %d = %v, want %v", i+1, got, w)
		}
	}
}

func TestRetryLinearAndNone(t *testing.T) {
	linear := NewRetryCalculator(RetryConfig{
		Strategy: configuration.RetryStrategyLinear, BaseDelay: 500 * time.Millisecond,
		MaxDelay: 10 * time.Second, Jitter: false,
	})
	if got := linear.CalculateDelay(3); got != 1500*time.Millisecond {
		t.Errorf("linear = %v", got)
	}
	none := NewRetryCalculator(RetryConfig{
		Strategy: configuration.RetryStrategyNone, BaseDelay: 500 * time.Millisecond, Jitter: false,
	})
	if got := none.CalculateDelay(9); got != 500*time.Millisecond {
		t.Errorf("none = %v", got)
	}
}

func TestRetryMaxDelayCap(t *testing.T) {
	rc := NewRetryCalculator(RetryConfig{
		Strategy:  configuration.RetryStrategyExponential,
		BaseDelay: time.Second, MaxDelay: 3 * time.Second, Jitter: false,
	})
	if got := rc.CalculateDelay(10); got != 3*time.Second {
		t.Errorf("cap = %v", got)
	}
}

func TestRetryJitterRange(t *testing.T) {
	rc := NewRetryCalculator(RetryConfig{
		Strategy:  configuration.RetryStrategyExponential,
		BaseDelay: 2 * time.Second, MaxDelay: time.Minute, Jitter: true,
	})
	for i := 0; i < 200; i++ {
		got := rc.CalculateDelay(1)
		if got < time.Second || got > 2*time.Second {
			t.Fatalf("jitter out of range: %v", got)
		}
	}
}

func TestCircuitBreakerOpensAndResets(t *testing.T) {
	cb := NewCircuitBreaker(CircuitBreakerConfig{Threshold: 3, Timeout: time.Minute})
	cb.RecordFailure()
	cb.RecordFailure()
	if cb.IsOpen() {
		t.Fatal("opened below threshold")
	}
	cb.RecordFailure()
	if !cb.IsOpen() {
		t.Fatal("did not open at threshold")
	}
	cb.RecordSuccess()
	if cb.IsOpen() {
		t.Fatal("success did not reset")
	}
}
