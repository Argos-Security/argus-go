/*
Jidar SDK - Chi Middleware

Provides middleware for Chi web framework.
*/
package middleware

import (
	"net"
	"net/http"
	"strings"

	"github.com/Jidar0x0/argus-go/argus"
)

// ChiMiddlewareConfig contains configuration for Chi middleware
type ChiMiddlewareConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Chi returns a Chi middleware function
func Chi(client *argus.Client, config *ChiMiddlewareConfig) func(http.Handler) http.Handler {
	if config == nil {
		config = &ChiMiddlewareConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   defaultGinExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path

			// Skip excluded paths
			if shouldSkipPath(path, config.ExcludePaths) {
				next.ServeHTTP(w, r)
				return
			}

			// Check if IP or user is blocked (fail-fast)
			clientIP := getClientIPChi(r)
			userID := getUserIDChi(r, config)
			if client != nil {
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
				"path":       path,
				"query":      r.URL.RawQuery,
				"user_id":    getUserIDChi(r, config),
				"ip_address": clientIP,
				"user_agent": r.UserAgent(),
				"status":     "success",
			}

			if config.IncludeHeaders {
				payload["headers"] = headerToMap(r.Header)
			}

			if config.Mode == "sync" {
				event, err := client.Ingest(payload, map[string]string{"source": "middleware-chi-sync"})
				if err != nil {
					next.ServeHTTP(w, r)
					return
				}

				if event.Signal == "BLOCK" || event.Signal == "block" {
					reason := "Request blocked by security policy"
					if event.Decision != nil {
						reason = event.Decision.Reason
					}
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("X-Jidar-Verdict", "BLOCK")
					w.Header().Set("X-Jidar-Reason", reason)
					w.WriteHeader(http.StatusForbidden)
					w.Write([]byte(`{"error":"blocked","reason":"` + reason + `"}`))
					return
				}

				w.Header().Set("X-Jidar-Verdict", event.Signal)
				if event.Decision != nil {
					w.Header().Set("X-Jidar-Reason", event.Decision.Reason)
				}
			} else {
				client.QueueEvent(payload, map[string]string{"source": "middleware-chi-async"})
				w.Header().Set("X-Jidar-Verdict", "allow")
				w.Header().Set("X-Jidar-Reason", "async_pending")
			}

			next.ServeHTTP(w, r)
		})
	}
}

type responseWriter struct {
	http.ResponseWriter
	decision *argus.Decision
}

func (w *responseWriter) WriteHeader(statusCode int) {
	w.ResponseWriter.WriteHeader(statusCode)
}

func getClientIPChi(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func getUserIDChi(r *http.Request, config *ChiMiddlewareConfig) string {
	headerName := config.IdentityHeader
	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := r.Header.Get(headerName); userID != "" {
		return userID
	}

	return "anonymous"
}
