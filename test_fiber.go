//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/gofiber/fiber/v2"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	apiKey := os.Getenv("JIDAR_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set JIDAR_API_KEY environment variable")
	}

	client, err := jidar.NewClient(
		apiKey,
		jidar.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	app := fiber.New()

	app.Use(middleware.Fiber(client, &middleware.FiberConfig{
		Mode:           "sync",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
		IdentityHeader: "X-User-ID",
	}))

	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok", "framework": "fiber"})
	})

	app.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"message":    "Fiber server with Jidar middleware",
			"client_ip":  c.IP(),
			"user_agent": c.Get("User-Agent"),
		})
	})

	app.Get("/protected", func(c *fiber.Ctx) error {
		if decision, ok := c.Locals("jidar_decision").(*jidar.Decision); ok {
			return c.JSON(fiber.Map{
				"message":   "Protected endpoint",
				"verdict":   decision.Verdict,
				"reason":    decision.Reason,
				"client_ip": c.IP(),
			})
		}
		return c.JSON(fiber.Map{"message": "Protected endpoint", "verdict": "allow"})
	})

	fmt.Println("Fiber test server running on :8892")
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health        - Health check")
	fmt.Println("  GET  /              - Public endpoint")
	fmt.Println("  GET  /protected     - Protected with Jidar")

	log.Fatal(app.Listen(":8892"))
}
