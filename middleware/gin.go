/*
argos SDK - Gin Middleware

Provides middleware for Gin web framework.
*/
package middleware

import (
	"gitlab.com/argossecops/argos-go/argos"
	"github.com/gin-gonic/gin"
)

// GinMiddlewareConfig contains configuration for Gin middleware
type GinMiddlewareConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Gin returns a Gin middleware handler
func Gin(client *argos.Client, config *GinMiddlewareConfig) gin.HandlerFunc {
	if config == nil {
		config = &GinMiddlewareConfig{
			Mode:           "async",
			IncludeHeaders: false,
			ExcludePaths:   DefaultExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(c *gin.Context) {
		// Skip excluded paths
		if shouldSkipPath(c.Request.URL.Path, config.ExcludePaths) {
			c.Next()
			return
		}

		clientIP := client.ExtractClientIP(c.Request)
		userID := client.ExtractUserID(c.Request, config.IdentityHeader)

		// Fail-fast block check
		status, err := client.CheckAccess(clientIP, userID)
		if err == nil && status.Blocked {
			reason := "Access blocked by security policy"
			if status.BlockReason != "" {
				reason = status.BlockReason
			}
			c.Header("X-Argos-Verdict", "BLOCK")
			c.Header("X-Argos-Reason", reason)
			c.JSON(403, gin.H{
				"error":  "blocked",
				"reason": reason,
			})
			c.Abort()
			return
		}

		// Build payload
		payload := client.BuildEventPayload(c.Request, userID, clientIP)
		if config.IncludeHeaders {
			payload["headers"] = headerToMap(c.Request.Header)
		}

		// Ingest or Queue
		metadata := map[string]string{"source": "middleware-gin-" + normalizeMode(config.Mode)}

		if config.Mode == "sync" {
			event, err := client.Ingest(payload, metadata)
			if err != nil {
				c.Header("X-Argos-Error", err.Error())
			} else if event != nil {
				c.Set("argos_event", event)
				if event.Signal == "BLOCK" || event.Signal == "block" {
					reason := "Request blocked by security policy"
					if event.Decision != nil {
						reason = event.Decision.Reason
					}
					c.Header("X-Argos-Verdict", "BLOCK")
					c.Header("X-Argos-Reason", reason)
					c.JSON(403, gin.H{
						"error":  "blocked",
						"reason": reason,
					})
					c.Abort()
					return
				}
				c.Header("X-Argos-Verdict", event.Signal)
				if event.Decision != nil {
					c.Header("X-Argos-Reason", event.Decision.Reason)
				}
			}
		} else {
			client.QueueEvent(payload, metadata)
			c.Header("X-Argos-Verdict", "allow")
			c.Header("X-Argos-Reason", "async_pending")
		}

		c.Next()
	}
}
