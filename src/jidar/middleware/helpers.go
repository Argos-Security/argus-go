/*
Jidar SDK - Middleware Helpers

Common helper functions for middleware.
*/
package middleware

import (
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// shouldSkipPath checks if a path should be skipped
func shouldSkipPath(path string, excludePaths []string) bool {
	for _, p := range excludePaths {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// buildPayload builds the event payload from HTTP request
func buildPayload(c interface{}, config interface{}) map[string]interface{} {
	payload := map[string]interface{}{
		"status": "success",
	}

	switch req := c.(type) {
	case *http.Request:
		payload["event_type"] = "http_request"
		payload["method"] = req.Method
		payload["path"] = req.URL.Path
		payload["query"] = req.URL.RawQuery
		payload["user_id"] = getUserID(req, config)
		payload["ip_address"] = getClientIP(req)
		payload["user_agent"] = req.UserAgent()

		if cfg, ok := config.(*GinMiddlewareConfig); ok && cfg.IncludeHeaders {
			payload["headers"] = headerToMap(req.Header)
		}

	case *gin.Context:
		payload["event_type"] = "http_request"
		payload["method"] = req.Request.Method
		payload["path"] = req.Request.URL.Path
		payload["query"] = req.Request.URL.RawQuery
		payload["user_id"] = getUserIDFromGin(req, config)
		payload["ip_address"] = getClientIP(req.Request)
		payload["user_agent"] = req.Request.UserAgent()

		if cfg, ok := config.(*GinMiddlewareConfig); ok && cfg.IncludeHeaders {
			payload["headers"] = headerToMap(req.Request.Header)
		}
	}

	return payload
}

// getClientIP extracts the client IP from the request
func getClientIP(req *http.Request) string {
	if forwarded := req.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	if realIP := req.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	ip, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return ip
}

// getUserID extracts the user ID from the request
func getUserID(req *http.Request, config interface{}) string {
	var headerName string

	if cfg, ok := config.(*GinMiddlewareConfig); ok {
		headerName = cfg.IdentityHeader
	}

	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := req.Header.Get(headerName); userID != "" {
		return userID
	}

	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
		if userID := req.Header.Get(h); userID != "" {
			return userID
		}
	}

	return "anonymous"
}

// getUserIDFromGin extracts user ID from gin context
func getUserIDFromGin(c *gin.Context, config interface{}) string {
	var headerName string

	if cfg, ok := config.(*GinMiddlewareConfig); ok {
		headerName = cfg.IdentityHeader
	}

	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := c.GetHeader(headerName); userID != "" {
		return userID
	}

	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
		if userID := c.GetHeader(h); userID != "" {
			return userID
		}
	}

	return "anonymous"
}

// headerToMap converts http.Header to map
func headerToMap(h http.Header) map[string]string {
	result := make(map[string]string)
	for k, v := range h {
		if len(v) > 0 {
			result[k] = v[0]
		}
	}
	return result
}
