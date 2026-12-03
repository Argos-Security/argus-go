package composition

import (
	"testing"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

func BenchmarkIngestStubTransport(b *testing.B) {
	stub := &stubTransport{}
	cfg := configuration.Defaults()
	cfg.APIKey = "bench"
	cfg.EnvironmentID = "11111111-1111-1111-1111-111111111111"
	cfg.FlushInterval = 0
	client := NewClient(&cfg, Ports{
		Transport: stub, SpecSource: emptySpec{}, Diagnostics: outbound.NullDiagnostics{},
	})
	defer client.Close()
	payload := map[string]interface{}{
		"event_type": "login", "user_id": "u", "client_ip": "203.0.113.7",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := client.Ingest(payload, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkQueueEnqueue(b *testing.B) {
	stub := &stubTransport{}
	cfg := configuration.Defaults()
	cfg.APIKey = "bench"
	cfg.EnvironmentID = "11111111-1111-1111-1111-111111111111"
	cfg.FlushInterval = 0
	cfg.QueueSize = 1_000_000
	client := NewClient(&cfg, Ports{
		Transport: stub, SpecSource: emptySpec{}, Diagnostics: outbound.NullDiagnostics{},
	})
	defer client.Close()
	payload := map[string]interface{}{
		"event_type": "login", "user_id": "u", "client_ip": "203.0.113.7",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		client.QueueEvent(payload, nil)
	}
}
