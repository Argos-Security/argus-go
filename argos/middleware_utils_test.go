package argos

import (
	"net/http/httptest"
	"testing"
	"time"
)

func mkTestClient(t *testing.T, opts ...Option) *Client {
	t.Helper()
	base := []Option{
		WithBaseURL("http://127.0.0.1:1"),
		WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
		WithFlushInterval(0),
		WithMaxRetries(0),
		WithTimeout(50 * time.Millisecond),
	}
	c, err := NewClient("k", append(base, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExtractClientIP_NoProxyTrustUsesRemoteAddr(t *testing.T) {
	c := mkTestClient(t)
	defer c.Close()

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.10:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := c.ExtractClientIP(r); got != "198.51.100.10" {
		t.Fatalf("got %q, spoofed XFF was trusted", got)
	}
}

func TestExtractClientIP_TrustedProxyHonoursXFF(t *testing.T) {
	c := mkTestClient(t, WithTrustedProxies([]string{"10.0.0.0/8"}))
	defer c.Close()

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.20, 10.9.9.9")
	if got := c.ExtractClientIP(r); got != "198.51.100.20" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractUserID_FallbackOrder(t *testing.T) {
	c := mkTestClient(t)
	defer c.Close()

	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Auth-User-ID", "u1")
	if got := c.ExtractUserID(r, ""); got != "u1" {
		t.Fatalf("got %q", got)
	}
	r.Header.Set("Remote-User", "u2")
	// X-Auth-User-ID comes before Remote-User in the fallback order.
	if got := c.ExtractUserID(r, "X-User-ID"); got != "u1" {
		t.Fatalf("got %q", got)
	}
}
