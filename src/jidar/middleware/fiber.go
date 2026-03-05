/*
Jidar SDK - Fiber Middleware

Provides middleware for Fiber web framework.
*/
package middleware

import (
	"strings"

	"github.com/gofiber/fiber/v2"
	"jidar-go/src/jidar"
)

// FiberConfig contains configuration for Fiber middleware
type FiberConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Fiber returns a Fiber middleware handler.
func Fiber(client *jidar.Client, config *FiberConfig) fiber.Handler {
	if config == nil {
		config = &FiberConfig{
			Mode:           "async",
			IncludeHeaders: true,
			ExcludePaths:   []string{"/health", "/metrics"},
			IdentityHeader: "X-User-ID",
		}
	}

	return func(c *fiber.Ctx) error {
		// Skip excluded paths
		if shouldSkipPath(c.Path(), config.ExcludePaths) {
			return c.Next()
		}

		// Check if IP or user is blocked (fail-fast)
		clientIP := getClientIPFromFiber(c)
		userID := getUserIDFromFiber(c, config)
		if client != nil {
			if userID != "anonymous" {
				status, err := client.CheckAccess(clientIP, userID)
				if err == nil && status.Blocked {
					c.Set("X-Jidar-Verdict", "block")
					c.Set("X-Jidar-Reason", "blocked:"+status.BlockReason)
					reason := status.BlockReason
					if reason == "" {
						reason = "Access blocked by Jidar"
					}
					return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
						"error":  "blocked",
						"reason": reason,
					})
				}
			} else {
				blocked, reason, err := client.IsBlocked(clientIP)
				if err == nil && blocked {
					c.Set("X-Jidar-Verdict", "block")
					c.Set("X-Jidar-Reason", "ip_blocked:"+reason)
					return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
						"error":  "blocked",
						"reason": "IP blocked by Jidar: " + reason,
					})
				}
			}
		}

		payload := map[string]interface{}{
			"event_type": c.Method(),
			"path":       c.Path(),
			"user_id":    getUserIDFromFiber(c, config),
			"ip_address": clientIP,
			"status":     "success",
		}

		if config.IncludeHeaders {
			headers := make(map[string]string)
			c.Request().Header.VisitAll(func(key, value []byte) {
				headers[string(key)] = string(value)
			})
			payload["headers"] = headers
		}

		if config.Mode == "sync" {
			// Synchronous: wait for decision
			event, err := client.Ingest(payload, map[string]string{"source": "middleware-fiber-sync"})
			if err == nil {
				decision, err := client.GetDecision(event.ID)
				if err == nil {
					c.Locals("jidar_decision", decision)

					if decision.Verdict == "block" || decision.Verdict == "Block" {
						return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
							"error":  "blocked",
							"reason": decision.Reason,
						})
					}
				}
			}
		} else {
			// Asynchronous: queue and continue
			client.QueueEvent(payload, map[string]string{"source": "middleware-fiber-async"})
		}

		err := c.Next()

		// Add response headers
		decision, _ := c.Locals("jidar_decision").(*jidar.Decision)
		if decision != nil {
			c.Set("X-Jidar-Verdict", decision.Verdict)
			c.Set("X-Jidar-Reason", decision.Reason)
		} else if config.Mode == "async" {
			c.Set("X-Jidar-Verdict", "allow")
			c.Set("X-Jidar-Reason", "async_pending")
		}

		return err
	}
}

func getClientIPFromFiber(c *fiber.Ctx) string {
	// Check X-Forwarded-For header
	if forwarded := c.Get("X-Forwarded-For"); forwarded != "" {
		parts := splitCommaSeparated(forwarded)
		if len(parts) > 0 {
			return parts[0]
		}
	}

	// Check X-Real-IP header
	if realIP := c.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	// Get from context
	ip := c.IP()
	if ip != "" {
		return ip
	}

	return "unknown"
}

func getUserIDFromFiber(c *fiber.Ctx, config *FiberConfig) string {
	headerName := config.IdentityHeader
	if headerName == "" {
		headerName = "X-User-ID"
	}

	if userID := c.Get(headerName); userID != "" {
		return userID
	}

	// Check common auth headers
	for _, h := range []string{"X-User-ID", "X-Auth-User-ID", "Remote-User"} {
		if userID := c.Get(h); userID != "" {
			return userID
		}
	}

	return "anonymous"
}

func splitCommaSeparated(s string) []string {
	var result []string
	for _, part := range strings.Split(s, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
