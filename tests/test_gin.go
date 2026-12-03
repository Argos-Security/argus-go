//go:build ignore

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/argos/models"
	"github.com/Argos-Security/argus-go/middleware"
	"github.com/gin-gonic/gin"
)

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		log.Fatal("Please set ARGOS_API_KEY environment variable")
	}

	client, err := argos.NewClient(
		apiKey,
		argos.WithBaseURL("http://argos-api.tachynoix.net"),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	r := gin.Default()

	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{
		Mode:           "sync",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
		IdentityHeader: "X-User-ID",
	}))

	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok", "framework": "gin"})
	})

	r.GET("/", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"message":    "Gin server with argos middleware",
			"client_ip":  c.ClientIP(),
			"user_agent": c.Request.UserAgent(),
		})
	})

	r.GET("/protected", func(c *gin.Context) {
		if decision, ok := c.Get("argos_decision"); ok {
			if d, ok := decision.(*models.Decision); ok {
				c.JSON(200, gin.H{
					"message":   "Protected endpoint",
					"verdict":   d.Verdict,
					"reason":    d.Reason,
					"client_ip": c.ClientIP(),
				})
				return
			}
		}
		c.JSON(200, gin.H{"message": "Protected endpoint", "verdict": "allow"})
	})

	r.POST("/api/login", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"message": "Login endpoint",
			"verdict": "processed",
		})
	})

	fmt.Println("Gin test server running on :8889")
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health        - Health check")
	fmt.Println("  GET  /              - Public endpoint")
	fmt.Println("  GET  /protected     - Protected with argos")
	fmt.Println("  POST /api/login     - Login endpoint")

	r.Run(":8889")
}
