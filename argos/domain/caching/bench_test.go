package caching

import (
	"testing"
	"time"
)

func BenchmarkCacheGetHit(b *testing.B) {
	c := NewBlocklistCache(time.Minute)
	c.Set("ip:203.0.113.7", true, "bench")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = c.Get("ip:203.0.113.7")
	}
}

func BenchmarkCacheGetMiss(b *testing.B) {
	c := NewBlocklistCache(time.Minute)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = c.Get("ip:10.0.0.1")
	}
}
