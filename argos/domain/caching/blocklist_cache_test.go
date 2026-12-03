package caching

import (
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestCacheHitAndMiss(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1000, 0)}
	c := NewBlocklistCacheWithClock(time.Minute, clock)
	if _, _, ok := c.Get("ip:1.2.3.4"); ok {
		t.Fatal("unexpected hit on empty cache")
	}
	c.Set("ip:1.2.3.4", true, "bad")
	blocked, reason, ok := c.Get("ip:1.2.3.4")
	if !ok || !blocked || reason != "bad" {
		t.Fatalf("get = %v %q %v", blocked, reason, ok)
	}
}

func TestCacheExpiresAtTTL(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1000, 0)}
	c := NewBlocklistCacheWithClock(10*time.Second, clock)
	c.Set("k", true, "r")
	clock.Advance(9999 * time.Millisecond)
	if _, _, ok := c.Get("k"); !ok {
		t.Fatal("expired early")
	}
	clock.Advance(time.Millisecond)
	if _, _, ok := c.Get("k"); ok {
		t.Fatal("did not expire at TTL")
	}
	if c.Len() != 0 {
		t.Fatalf("expired entry not removed, len=%d", c.Len())
	}
}

func TestCacheSetWithTTLAndClear(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1000, 0)}
	c := NewBlocklistCacheWithClock(time.Hour, clock)
	c.SetWithTTL("k", true, "r", time.Second)
	clock.Advance(2 * time.Second)
	if _, _, ok := c.Get("k"); ok {
		t.Fatal("custom TTL not honoured")
	}
	c.Set("x", false, "")
	if c.Len() != 1 {
		t.Fatalf("len = %d", c.Len())
	}
	c.Clear()
	if c.Len() != 0 {
		t.Fatal("clear did not empty cache")
	}
}
