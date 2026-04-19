package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
	"github.com/labstack/echo/v4"
)

func main() {
	apiKey := os.Getenv("JIDAR_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set JIDAR_API_KEY environment variable")
	}

	client, err := argus.NewClient(
		apiKey,
		argus.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	e := echo.New()

	e.Use(middleware.Echo(client, &middleware.EchoMiddlewareConfig{
		Mode:           "sync",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
		IdentityHeader: "X-User-ID",
	}))

	e.GET("/health", func(c echo.Context) error {
		return c.JSON(200, map[string]string{"status": "ok", "framework": "echo"})
	})

	e.GET("/", func(c echo.Context) error {
		return c.JSON(200, map[string]interface{}{
			"message":    "Echo server with Argus middleware",
			"client_ip":  c.RealIP(),
			"user_agent": c.Request().UserAgent(),
		})
	})

	e.GET("/protected", func(c echo.Context) error {
		if decision, ok := c.Get("argus_decision").(*argus.Decision); ok {
			return c.JSON(200, map[string]interface{}{
				"message":   "Protected endpoint",
				"verdict":   decision.Verdict,
				"reason":    decision.Reason,
				"client_ip": c.RealIP(),
			})
		}
		return c.JSON(200, map[string]string{"message": "Protected endpoint", "verdict": "allow"})
	})

	fmt.Println("Echo test server running on :8890")
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health        - Health check")
	fmt.Println("  GET  /              - Public endpoint")
	fmt.Println("  GET  /protected     - Protected with Argus")

	e.Start(":8890")
}
