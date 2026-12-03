package argos_test

import (
	"net/http/httptest"
	"testing"

	"github.com/Argos-Security/argus-go/argos"
)

type nilDiagnostics struct{}

func (nilDiagnostics) Infof(string, ...interface{})  {}
func (nilDiagnostics) Warnf(string, ...interface{})  {}
func (nilDiagnostics) Errorf(string, ...interface{}) {}

func BenchmarkIngestLoopbackHTTP(b *testing.B) {
	strict := &strictServer{}
	srv := httptest.NewServer(strict)
	defer srv.Close()
	client, err := argos.NewClient("secret",
		argos.WithBaseURL(srv.URL),
		argos.WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
		argos.WithMaxRetries(0),
		argos.WithFlushInterval(0),
		argos.WithDiagnostics(nilDiagnostics{}),
	)
	if err != nil {
		b.Fatal(err)
	}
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
