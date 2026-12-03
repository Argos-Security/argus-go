package events

import "testing"

func BenchmarkNormalizeFlatEvent(b *testing.B) {
	payload := map[string]interface{}{
		"event_type": "login", "user_id": "u", "client_ip": "203.0.113.7",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := NormalizeEventPayload(payload, ""); err != nil {
			b.Fatal(err)
		}
	}
}
