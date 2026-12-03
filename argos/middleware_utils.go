// Receiver-bound helpers used by the framework middlewares
// (extracting client IP and user-ID from an incoming `*http.Request`).
package argos

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ExtractClientIP extracts the real client IP from the request. Proxy headers
// (X-Forwarded-For / X-Real-IP) are only honoured when the direct peer is in
// TrustedProxies; otherwise a client could spoof its own IP.
func (c *Client) ExtractClientIP(r *http.Request) string {
	cfg := c.cc.Config()

	direct := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		direct = host
	}
	if len(cfg.TrustedProxies) == 0 || !isTrustedProxy(direct, cfg.TrustedProxies) {
		return direct
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ips := strings.Split(xff, ",")
		// Right-to-left scan for the first non-trusted IP.
		for i := len(ips) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(ips[i])
			if ip == "" {
				continue
			}
			if !isTrustedProxy(ip, cfg.TrustedProxies) {
				return ip
			}
		}
		return strings.TrimSpace(ips[0])
	}

	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	return direct
}

func isTrustedProxy(ipStr string, proxies []string) bool {
	if len(proxies) == 0 {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, cidr := range proxies {
		if _, network, err := net.ParseCIDR(cidr); err == nil {
			if network.Contains(ip) {
				return true
			}
		} else if cidr == ipStr {
			return true
		}
	}
	return false
}

// ExtractUserID returns the user-ID from the configured identity header
// (falls back to X-User-ID, X-Auth-User-ID, Remote-User).
func (c *Client) ExtractUserID(r *http.Request, customHeader string) string {
	header := customHeader
	if header == "" {
		header = "X-User-ID"
	}
	if v := r.Header.Get(header); v != "" {
		return v
	}
	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
		if v := r.Header.Get(h); v != "" {
			return v
		}
	}
	return ""
}

// BuildEventPayload constructs the `payload` map (event + actor + data)
// that framework middlewares ship to Ingest. Reads the body (best-effort)
// and restores it on the request so downstream handlers still see it.
func (c *Client) BuildEventPayload(r *http.Request, userID, clientIP string) map[string]interface{} {
	headers := map[string]string{}
	for k, vs := range r.Header {
		if len(vs) > 0 {
			headers[k] = vs[0]
		}
	}
	query := map[string]string{}
	for k, vs := range r.URL.Query() {
		if len(vs) > 0 {
			query[k] = vs[0]
		}
	}

	var bodyStr string
	if r.Body != nil {
		buf, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		bodyStr = string(buf)
		// Restore body so the route handler can read it.
		r.Body = io.NopCloser(bytes.NewReader(buf))
	}

	isAjax := r.Header.Get("X-Requested-With") == "XMLHttpRequest" ||
		strings.Contains(r.Header.Get("Accept"), "application/json")

	return map[string]interface{}{
		"event": map[string]interface{}{
			"type":      "http_request",
			"method":    r.Method,
			"path":      r.URL.Path,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		},
		"actor": map[string]interface{}{
			"user_id": userID,
			"ip":      clientIP,
			"ua":      r.Header.Get("User-Agent"),
		},
		"data": map[string]interface{}{
			"headers":        headers,
			"query":          query,
			"body":           bodyStr,
			"content_length": int64(len(bodyStr)),
			"is_ajax":        isAjax,
		},
	}
}
