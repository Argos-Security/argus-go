// Package caching is the in-memory TTL cache for blocklist lookups.
package caching

import (
	"sync"
	"time"

	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type entry struct {
	blocked   bool
	reason    string
	expiresAt time.Time
}

// BlocklistCache is process-local. Time comes from a Clock port so tests can
// advance it without sleeping.
type BlocklistCache struct {
	ttl   time.Duration
	clock outbound.Clock
	mu    sync.RWMutex
	data  map[string]entry
}

// NewBlocklistCache returns a cache using the system clock.
func NewBlocklistCache(ttl time.Duration) *BlocklistCache {
	return NewBlocklistCacheWithClock(ttl, outbound.SystemClock{})
}

// NewBlocklistCacheWithClock lets callers (and tests) inject a clock.
func NewBlocklistCacheWithClock(ttl time.Duration, clock outbound.Clock) *BlocklistCache {
	if clock == nil {
		clock = outbound.SystemClock{}
	}
	return &BlocklistCache{ttl: ttl, clock: clock, data: make(map[string]entry)}
}

// Get returns (blocked, reason, ok). ok=false means cache miss or expired.
func (c *BlocklistCache) Get(key string) (bool, string, bool) {
	c.mu.RLock()
	e, ok := c.data[key]
	c.mu.RUnlock()
	if !ok || !c.clock.Now().Before(e.expiresAt) {
		if ok {
			c.mu.Lock()
			delete(c.data, key)
			c.mu.Unlock()
		}
		return false, "", false
	}
	return e.blocked, e.reason, true
}

// Set stores key for the cache TTL.
func (c *BlocklistCache) Set(key string, blocked bool, reason string) {
	c.SetWithTTL(key, blocked, reason, c.ttl)
}

// SetWithTTL stores key for an explicit duration (used by auto-block).
func (c *BlocklistCache) SetWithTTL(key string, blocked bool, reason string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = c.ttl
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[key] = entry{blocked: blocked, reason: reason, expiresAt: c.clock.Now().Add(ttl)}
}

// Clear empties the cache.
func (c *BlocklistCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]entry)
}

// Len returns the number of entries (including expired-but-not-yet-read).
func (c *BlocklistCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.data)
}
