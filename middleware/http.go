/*
argos SDK - Go HTTP Middleware

Provides middleware for standard library net/http.
*/
package middleware

import (
	"encoding/json"
	"net/http"

	"github.com/Argos-Security/argus-go/argos"
)

// HTTPConfig contains configuration for HTTP middleware
type HTTPConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// HTTP returns a standard library HTTP middleware handler.
func HTTP(client *argos.Client, config *HTTPConfig) func(http.Handler) http.Handler {
	if config == nil {
		config = &HTTPConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   DefaultExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip excluded paths
			if shouldSkipPath(r.URL.Path, config.ExcludePaths) {
				next.ServeHTTP(w, r)
				return
			}

			clientIP := client.ExtractClientIP(r)
			userID := client.ExtractUserID(r, config.IdentityHeader)

			// Fail-fast block check
			status, err := client.CheckAccess(clientIP, userID)
			if err == nil && status.Blocked {
				reason := "Access blocked by security policy"
				if status.BlockReason != "" {
					reason = status.BlockReason
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Argos-Verdict", "BLOCK")
				w.Header().Set("X-Argos-Reason", reason)
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "blocked", "reason": reason})
				return
			}

			// Build payload
			payload := client.BuildEventPayload(r, userID, clientIP)

			metadata := map[string]string{"source": "middleware-http-" + normalizeMode(config.Mode)}

			if config.Mode == "sync" {
				event, err := client.Ingest(payload, metadata)
				if err == nil && event != nil {
					if event.IsBlocked() {
						reason := "Request blocked by security policy"
						if event.Decision != nil {
							reason = event.Decision.Reason
						}
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("X-Argos-Verdict", "BLOCK")
						w.Header().Set("X-Argos-Reason", reason)
						w.WriteHeader(http.StatusForbidden)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "blocked", "reason": reason})
						return
					}
					w.Header().Set("X-Argos-Verdict", event.Signal)
					if event.Decision != nil {
						w.Header().Set("X-Argos-Reason", event.Decision.Reason)
					}
				}
			} else {
				client.QueueEvent(payload, metadata)
				w.Header().Set("X-Argos-Verdict", "allow")
				w.Header().Set("X-Argos-Reason", "async_pending")
			}

			next.ServeHTTP(w, r)
		})
	}
}

// WrapHandler wraps a standard library HTTP handler with argos middleware.
func WrapHandler(client *argos.Client, handler http.Handler, config *HTTPConfig) http.Handler {
	middleware := HTTP(client, config)
	return middleware(handler)
}
