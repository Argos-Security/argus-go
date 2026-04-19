/*
Jidar SDK - Echo Middleware

Provides middleware for Echo web framework.
*/
package middleware

import (
	"strings"

	"github.com/Jidar0x0/argus-go/argus"
	"github.com/labstack/echo/v4"
)

// EchoMiddlewareConfig contains configuration for Echo middleware
type EchoMiddlewareConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Echo returns an Echo middleware handler
func Echo(client *argus.Client, config *EchoMiddlewareConfig) echo.MiddlewareFunc {
	if config == nil {
		config = &EchoMiddlewareConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   defaultGinExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Skip excluded paths
			if shouldSkipPath(c.Request().URL.Path, config.ExcludePaths) {
				return next(c)
			}

			// Check if IP or user is blocked (fail-fast)
			clientIP := getClientIPEcho(c)
			userID := getUserIDEcho(c, config)
			if client != nil {
				if userID != "anonymous" {
					status, err := client.CheckAccess(clientIP, userID)
					if err == nil && status.Blocked {
						c.Response().Header().Set("X-Jidar-Verdict", "block")
						c.Response().Header().Set("X-Jidar-Reason", "blocked:"+status.BlockReason)
						reason := status.BlockReason
						if reason == "" {
							reason = "Access blocked by Jidar"
						}
						return c.JSON(403, map[string]string{
							"error":  "blocked",
							"reason": reason,
						})
					}
				} else {
					blocked, reason, err := client.IsBlocked(clientIP)
					if err == nil && blocked {
						c.Response().Header().Set("X-Jidar-Verdict", "block")
						c.Response().Header().Set("X-Jidar-Reason", "ip_blocked:"+reason)
						return c.JSON(403, map[string]string{
							"error":  "blocked",
							"reason": "IP blocked by Jidar: " + reason,
						})
					}
				}
			}

			payload := map[string]interface{}{
				"event_type": c.Request().Method,
				"path":       c.Request().URL.Path,
				"query":      c.Request().URL.RawQuery,
				"user_id":    getUserIDEcho(c, config),
				"ip_address": clientIP,
				"user_agent": c.Request().UserAgent(),
				"status":     "success",
			}

			if config.IncludeHeaders {
				payload["headers"] = headerToMapEcho(c.Request().Header)
			}

			if config.Mode == "sync" {
				event, err := client.Ingest(payload, map[string]string{"source": "middleware-echo-sync"})
				if err != nil {
					return next(c)
				}

				c.Set("argus_event", event)

				if event.Signal == "BLOCK" || event.Signal == "block" {
					reason := "Request blocked by security policy"
					if event.Decision != nil {
						reason = event.Decision.Reason
					}
					c.Response().Header().Set("X-Jidar-Verdict", "BLOCK")
					c.Response().Header().Set("X-Jidar-Reason", reason)
					return c.JSON(403, map[string]string{
						"error":  "blocked",
						"reason": reason,
					})
				}
			} else {
				client.QueueEvent(payload, map[string]string{"source": "middleware-echo-async"})
			}

			err := next(c)

			// Add response headers
			eventVal := c.Get("argus_event")
			if eventVal != nil {
				if event, ok := eventVal.(*argus.Event); ok {
					c.Response().Header().Set("X-Jidar-Verdict", event.Signal)
					if event.Decision != nil {
						c.Response().Header().Set("X-Jidar-Reason", event.Decision.Reason)
					}
				}
			} else if config.Mode == "async" {
				c.Response().Header().Set("X-Jidar-Verdict", "allow")
				c.Response().Header().Set("X-Jidar-Reason", "async_pending")
			}

			return err
		}
	}
}

func getClientIPEcho(c echo.Context) string {
	// Check X-Forwarded-For header
	if forwarded := c.Request().Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	// Check X-Real-IP header
	if realIP := c.Request().Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	ip := c.RealIP()
	if ip != "" {
		return ip
	}

	return "unknown"
}

func getUserIDEcho(c echo.Context, config *EchoMiddlewareConfig) string {
	headerName := config.IdentityHeader
	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := c.Request().Header.Get(headerName); userID != "" {
		return userID
	}

	return "anonymous"
}

func headerToMapEcho(h map[string][]string) map[string]string {
	result := make(map[string]string)
	for k, v := range h {
		if len(v) > 0 {
			result[k] = v[0]
		}
	}
	return result
}
