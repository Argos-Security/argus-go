/*
Jidar SDK - Go HTTP Middleware

Provides middleware for standard library net/http.
*/
package middleware

import (
	"net"
	"net/http"
	"strings"

	"jidar-go/src/jidar"
)

// HTTPConfig contains configuration for HTTP middleware
type HTTPConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// HTTP returns a standard library HTTP middleware handler.
// This works with any framework that uses http.Handler.
func HTTP(client *jidar.Client, config *HTTPConfig) func(http.Handler) http.Handler {
	if config == nil {
		config = &HTTPConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   []string{"/health", "/metrics"},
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

			clientIP := getClientIPFromRequest(r)

			// Check if IP or user is blocked (fail-fast)
			if client != nil {
				userID := getUserIDFromRequest(r, config)
				// Skip block check for anonymous users
				if userID != "anonymous" {
					status, err := client.CheckAccess(clientIP, userID)
					if err == nil && status.Blocked {
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("X-Jidar-Verdict", "block")
						w.Header().Set("X-Jidar-Reason", "blocked:"+status.BlockReason)
						w.WriteHeader(http.StatusForbidden)
						reason := status.BlockReason
						if reason == "" {
							reason = "Access blocked by Jidar"
						}
						w.Write([]byte(`{"error":"blocked","reason":"` + reason + `"}`))
						return
					}
				} else {
					// For anonymous users, only check IP
					blocked, reason, err := client.IsBlocked(clientIP)
					if err == nil && blocked {
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("X-Jidar-Verdict", "block")
						w.Header().Set("X-Jidar-Reason", "ip_blocked:"+reason)
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte(`{"error":"blocked","reason":"IP blocked by Jidar: ` + reason + `"}`))
						return
					}
				}
			}

			payload := map[string]interface{}{
				"event_type": r.Method,
				"path":       r.URL.Path,
				"user_id":    getUserIDFromRequest(r, config),
				"ip_address": clientIP,
				"status":     "success",
			}

			if config.IncludeHeaders {
				payload["headers"] = headerToMap(r.Header)
			}

			var decision *jidar.Decision

			if config.Mode == "sync" {
				// Synchronous: wait for decision
				event, err := client.Ingest(payload, map[string]string{"source": "middleware-http-sync"})
				if err == nil {
					decision, _ = client.GetDecision(event.ID)
				}

				if decision != nil && (decision.Verdict == "block" || decision.Verdict == "Block") {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("X-Jidar-Verdict", "block")
					w.Header().Set("X-Jidar-Reason", decision.Reason)
					w.WriteHeader(http.StatusForbidden)
					w.Write([]byte(`{"error":"blocked","reason":"` + decision.Reason + `"}`))
					return
				}
			} else {
				// Asynchronous: queue and continue
				client.QueueEvent(payload, map[string]string{"source": "middleware-http-async"})
			}

			// Wrap response writer to capture decision
			rw := &statusResponseWriter{ResponseWriter: w}
			next.ServeHTTP(rw, r)

			// Add response headers
			if decision != nil {
				w.Header().Set("X-Jidar-Verdict", decision.Verdict)
				w.Header().Set("X-Jidar-Reason", decision.Reason)
			} else if config.Mode == "async" {
				w.Header().Set("X-Jidar-Verdict", "allow")
				w.Header().Set("X-Jidar-Reason", "async_pending")
			}
		})
	}
}

// WrapHandler wraps a standard library HTTP handler with Jidar middleware.
// This is useful for gorilla/mux, chi, or any http.Handler based router.
func WrapHandler(client *jidar.Client, handler http.Handler, config *HTTPConfig) http.Handler {
	middleware := HTTP(client, config)
	return middleware(handler)
}

// WrapMux wraps a gorilla/mux Router with Jidar middleware.
func WrapMux(client *jidar.Client, mux *http.ServeMux, config *HTTPConfig) http.Handler {
	return WrapHandler(client, mux, config)
}

type statusResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
	statusCode  int
}

func (w *statusResponseWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.statusCode = statusCode
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(statusCode)
	}
}

func (w *statusResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.statusCode = http.StatusOK
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func getClientIPFromRequest(r *http.Request) string {
	// Check X-Forwarded-For header
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	// Check X-Real-IP header
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	// Fall back to remote address
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func getUserIDFromRequest(r *http.Request, config *HTTPConfig) string {
	headerName := config.IdentityHeader
	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := r.Header.Get(headerName); userID != "" {
		return userID
	}

	// Check common auth headers
	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
		if userID := r.Header.Get(h); userID != "" {
			return userID
		}
	}

	return "anonymous"
}
