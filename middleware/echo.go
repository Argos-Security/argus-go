/*
argos SDK - Echo Middleware

Provides middleware for Echo web framework.
*/
package middleware

import (
	"gitlab.com/argossecops/argos-go/argos"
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
func Echo(client *argos.Client, config *EchoMiddlewareConfig) echo.MiddlewareFunc {
	if config == nil {
		config = &EchoMiddlewareConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   DefaultExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Skip excluded paths
			if shouldSkipPath(c.Request().URL.Path, config.ExcludePaths) {
				return next(c)
			}

			clientIP := client.ExtractClientIP(c.Request())
			userID := client.ExtractUserID(c.Request(), config.IdentityHeader)

			// Fail-fast block check
			status, err := client.CheckAccess(clientIP, userID)
			if err == nil && status.Blocked {
				reason := "Access blocked by security policy"
				if status.BlockReason != "" {
					reason = status.BlockReason
				}
				c.Response().Header().Set("X-Argos-Verdict", "BLOCK")
				c.Response().Header().Set("X-Argos-Reason", reason)
				return c.JSON(403, map[string]string{
					"error":  "blocked",
					"reason": reason,
				})
			}

			// Build payload
			payload := client.BuildEventPayload(c.Request(), userID, clientIP)
			if config.IncludeHeaders {
				payload["headers"] = headerToMap(c.Request().Header)
			}

			metadata := map[string]string{"source": "middleware-echo-" + normalizeMode(config.Mode)}

			if config.Mode == "sync" {
				event, err := client.Ingest(payload, metadata)
				if err == nil && event != nil {
					if event.Signal == "BLOCK" || event.Signal == "block" {
						reason := "Request blocked by security policy"
						if event.Decision != nil {
							reason = event.Decision.Reason
						}
						c.Response().Header().Set("X-Argos-Verdict", "BLOCK")
						c.Response().Header().Set("X-Argos-Reason", reason)
						return c.JSON(403, map[string]string{
							"error":  "blocked",
							"reason": reason,
						})
					}
					c.Set("argos_event", event)
					c.Response().Header().Set("X-Argos-Verdict", event.Signal)
					if event.Decision != nil {
						c.Response().Header().Set("X-Argos-Reason", event.Decision.Reason)
					}
				}
			} else {
				client.QueueEvent(payload, metadata)
				c.Response().Header().Set("X-Argos-Verdict", "allow")
				c.Response().Header().Set("X-Argos-Reason", "async_pending")
			}

			return next(c)
		}
	}
}
