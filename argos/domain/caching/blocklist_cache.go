// Package caching is the in-memory TTL cache for blocklist lookups.
package caching

import (
	"sync"
	"time"
)

type entry struct {
	blocked   bool
	reason    string
	expiresAt time.Time
}

// BlocklistCache is process-local.
type BlocklistCache struct {
	ttl  time.Duration
	mu   sync.RWMutex
	data map[string]entry
}

func NewBlocklistCache(ttl time.Duration) *BlocklistCache {
	return &BlocklistCache{ttl: ttl, data: make(map[string]entry)}
}

// Get returns (blocked, reason, ok). `ok=false` means cache miss or expired.
func (c *BlocklistCache) Get(key string) (bool, string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.data[key]
	if !ok || time.Now().After(e.expiresAt) {
		return false, "", false
	}
	return e.blocked, e.reason, true
}

func (c *BlocklistCache) Set(key string, blocked bool, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[key] = entry{blocked: blocked, reason: reason, expiresAt: time.Now().Add(c.ttl)}
}

func (c *BlocklistCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]entry)
}
