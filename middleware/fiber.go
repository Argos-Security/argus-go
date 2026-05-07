/*
argos SDK - Fiber Middleware

Provides middleware for Fiber web framework.
*/
package middleware

import (
	"strings"

	"gitlab.com/argossecops/argus-go/argos"
	"github.com/gofiber/fiber/v2"
)

// FiberConfig contains configuration for Fiber middleware
type FiberConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Fiber returns a Fiber middleware handler.
func Fiber(client *argos.Client, config *FiberConfig) fiber.Handler {
	if config == nil {
		config = &FiberConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   DefaultExcludePaths,
			IdentityHeader: "X-User-ID",
		}
	}

	return func(c *fiber.Ctx) error {
		// Skip excluded paths
		if shouldSkipPath(c.Path(), config.ExcludePaths) {
			return c.Next()
		}

		clientIP := c.IP()
		if forwarded := c.Get("X-Forwarded-For"); forwarded != "" {
			clientIP = strings.TrimSpace(strings.Split(forwarded, ",")[0])
		}
		
		userID := c.Get(config.IdentityHeader)
		if userID == "" {
			for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
				if userID = c.Get(h); userID != "" {
					break
				}
			}
		}
		if userID == "" {
			userID = "anonymous"
		}

		// Fail-fast block check
		status, err := client.CheckAccess(clientIP, userID)
		if err == nil && status.Blocked {
			reason := "Access blocked by security policy"
			if status.BlockReason != "" {
				reason = status.BlockReason
			}
			c.Set("X-Argos-Verdict", "BLOCK")
			c.Set("X-Argos-Reason", reason)
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":  "blocked",
				"reason": reason,
			})
		}

		// Build payload
		payload := map[string]interface{}{
			"event_type": c.Method(),
			"path":       c.Path(),
			"query":      string(c.Request().URI().QueryString()),
			"user_id":    userID,
			"ip_address": clientIP,
			"user_agent": c.Get("User-Agent"),
			"status":     "success",
		}

		if config.IncludeHeaders {
			headers := make(map[string]string)
			c.Request().Header.VisitAll(func(key, value []byte) {
				headers[string(key)] = string(value)
			})
			payload["headers"] = headers
		}

		metadata := map[string]string{"source": "middleware-fiber-" + normalizeMode(config.Mode)}

		if config.Mode == "sync" {
			event, err := client.Ingest(payload, metadata)
			if err == nil && event != nil {
				if event.Signal == "BLOCK" || event.Signal == "block" {
					reason := "Request blocked by security policy"
					if event.Decision != nil {
						reason = event.Decision.Reason
					}
					c.Set("X-Argos-Verdict", "BLOCK")
					c.Set("X-Argos-Reason", reason)
					return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
						"error":  "blocked",
						"reason": reason,
					})
				}
				c.Locals("argos_event", event)
				c.Set("X-Argos-Verdict", event.Signal)
				if event.Decision != nil {
					c.Set("X-Argos-Reason", event.Decision.Reason)
				}
			}
		} else {
			client.QueueEvent(payload, metadata)
			c.Set("X-Argos-Verdict", "allow")
			c.Set("X-Argos-Reason", "async_pending")
		}

		return c.Next()
	}
}
