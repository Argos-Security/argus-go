/*
argos SDK - Middleware Helpers

Common helper functions for middleware.
*/
package middleware

import (
	"strings"
)

// DefaultExcludePaths are paths that the middleware will skip by default
var DefaultExcludePaths = []string{"/health", "/metrics", "/_health", "/favicon.ico"}

// shouldSkipPath checks if a path should be skipped based on exclude list
func shouldSkipPath(path string, excludePaths []string) bool {
	for _, p := range excludePaths {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// headerToMap converts http.Header (already extracted) to a simple map
func headerToMap(headers map[string][]string) map[string]string {
	result := make(map[string]string)
	for k, v := range headers {
		if len(v) > 0 {
			result[k] = v[0]
		}
	}
	return result
}

// normalizeMode ensures mode is either "sync" or "async"
func normalizeMode(mode string) string {
	if strings.ToLower(mode) == "sync" {
		return "sync"
	}
	return "async"
}
