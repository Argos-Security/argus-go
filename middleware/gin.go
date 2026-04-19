/*
Jidar SDK - Gin Middleware

Provides middleware for Gin web framework.
*/
package middleware

import (
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/gin-gonic/gin"
)

// GinMiddlewareConfig contains configuration for Gin middleware
type GinMiddlewareConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

var defaultGinExcludePaths = []string{"/health", "/metrics", "/_health"}

// Gin returns a Gin middleware handler
func Gin(client *argus.Client, config *GinMiddlewareConfig) gin.HandlerFunc {
	if config == nil {
		config = &GinMiddlewareConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   defaultGinExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(c *gin.Context) {
		// Skip excluded paths
		if shouldSkipPath(c.Request.URL.Path, config.ExcludePaths) {
			c.Next()
			return
		}

		// Check if IP or user is blocked (fail-fast)
		clientIP := getClientIP(c.Request)
		userID := getUserID(c.Request, config)
		if client != nil {
			if userID != "anonymous" {
				status, err := client.CheckAccess(clientIP, userID)
				if err == nil && status.Blocked {
					c.Header("X-Jidar-Verdict", "block")
					c.Header("X-Jidar-Reason", "blocked:"+status.BlockReason)
					reason := status.BlockReason
					if reason == "" {
						reason = "Access blocked by Jidar"
					}
					c.JSON(403, gin.H{
						"error":  "blocked",
						"reason": reason,
					})
					c.Abort()
					return
				}
			} else {
				blocked, reason, err := client.IsBlocked(clientIP)
				if err == nil && blocked {
					c.Header("X-Jidar-Verdict", "block")
					c.Header("X-Jidar-Reason", "ip_blocked:"+reason)
					c.JSON(403, gin.H{
						"error":  "blocked",
						"reason": "IP blocked by Jidar: " + reason,
					})
					c.Abort()
					return
				}
			}
		}

		payload := buildPayload(c.Request, config)

		if config.Mode == "sync" {
			// Synchronous: wait for decision
			event, err := client.Ingest(payload, map[string]string{"source": "middleware-gin-sync"})
			if err != nil {
				c.Next()
				return
			}

			// Store event in context (contains Signal/Verdict from ingest response)
			c.Set("argus_event", event)

			// Block if verdict is BLOCK
			if event.Signal == "BLOCK" || event.Signal == "block" {
				reason := "Request blocked by security policy"
				if event.Decision != nil {
					reason = event.Decision.Reason
				}
				c.Header("X-Jidar-Verdict", "BLOCK")
				c.Header("X-Jidar-Reason", reason)
				c.JSON(403, gin.H{
					"error":  "blocked",
					"reason": reason,
				})
				c.Abort()
				return
			}
		} else {
			// Asynchronous: queue and continue
			client.QueueEvent(payload, map[string]string{"source": "middleware-gin-async"})
		}

		c.Next()

		// Add response headers
		if eventVal, exists := c.Get("argus_event"); exists {
			if event, ok := eventVal.(*argus.Event); ok {
				c.Header("X-Jidar-Verdict", event.Signal)
				if event.Decision != nil {
					c.Header("X-Jidar-Reason", event.Decision.Reason)
				}
			}
		} else if config.Mode == "async" {
			c.Header("X-Jidar-Verdict", "allow")
			c.Header("X-Jidar-Reason", "async_pending")
		}
	}
}
