package argos

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ExtractClientIP extracts the client's real IP address from the request.
// It respects X-Forwarded-For and X-Real-IP headers, and handles trusted proxies.
func (c *Client) ExtractClientIP(r *http.Request) string {
	// Check X-Forwarded-For
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ips := strings.Split(xff, ",")
		// Iterate from right to left to find the first non-trusted IP
		for i := len(ips) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(ips[i])
			if !c.isTrustedProxy(ip) {
				return ip
			}
		}
		// If all are trusted, return the leftmost one
		return strings.TrimSpace(ips[0])
	}

	// Check X-Real-IP
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		if !c.isTrustedProxy(xri) {
			return xri
		}
	}

	// Fallback to RemoteAddr
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// isTrustedProxy checks if an IP is in the trusted proxies list
func (c *Client) isTrustedProxy(ipStr string) bool {
	if len(c.config.TrustedProxies) == 0 {
		return false
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, cidr := range c.config.TrustedProxies {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil {
			if network.Contains(ip) {
				return true
			}
		} else {
			// If not a CIDR, check as literal IP
			if cidr == ipStr {
				return true
			}
		}
	}

	return false
}

// ExtractUserID extracts the user ID from the request using the configured header or defaults.
func (c *Client) ExtractUserID(r *http.Request, customHeader string) string {
	headerName := customHeader
	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := r.Header.Get(headerName); userID != "" {
		return userID
	}

	// Default common headers
	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User", "X-Authenticated-User"} {
		if userID := r.Header.Get(h); userID != "" {
			return userID
		}
	}

	return "anonymous"
}

// BuildEventPayload creates a standard event payload from an HTTP request.
func (c *Client) BuildEventPayload(r *http.Request, userID, clientIP string) map[string]interface{} {
	return c.BuildEventPayloadWithResources(r, userID, clientIP, "", nil)
}

// BuildEventPayloadWithResources creates a standard event payload with resource pattern and IDs.
func (c *Client) BuildEventPayloadWithResources(r *http.Request, userID, clientIP, pattern string, resourceIDs map[string]string) map[string]interface{} {
	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	query := make(map[string]string)
	for k, v := range r.URL.Query() {
		if len(v) > 0 {
			query[k] = v[0]
		}
	}

	isAjax := r.Header.Get("X-Requested-With") == "XMLHttpRequest" ||
		strings.Contains(r.Header.Get("Accept"), "application/json")

	// Read body if present
	var body string
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		body = string(bodyBytes)
	}

	event := map[string]interface{}{
		"type":      "http_request",
		"method":    r.Method,
		"path":      r.URL.Path,
		"timestamp": time.Now().Format(time.RFC3339),
	}
	if pattern != "" {
		event["pattern"] = pattern
	}

	payload := map[string]interface{}{
		"event": event,
		"actor": map[string]interface{}{
			"user_id": userID,
			"ip":      clientIP,
			"ua":      r.UserAgent(),
		},
		"data": map[string]interface{}{
			"headers":        headers,
			"query":          query,
			"body":           body,
			"content_length": r.ContentLength,
			"is_ajax":        isAjax,
		},
	}
	
	if resourceIDs != nil {
		payload["actor"].(map[string]interface{})["resource_ids"] = resourceIDs
	}

	return payload
}
