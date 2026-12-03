/*
argos SDK - Example

Demonstrates how to use the argos SDK in a Go application.
*/
package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/argos/models"
	"github.com/Argos-Security/argus-go/middleware"

	"github.com/gin-gonic/gin"
)

func main() {
	// Create client
	client, err := argos.NewClient(
		os.Getenv("ARGOS_API_KEY"),
		argos.WithEnvironmentID(os.Getenv("ARGOS_ENVIRONMENT_ID")),
		argos.WithMaxRetries(3),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	// Initialize client (auto-detects environment ID)
	if err := client.Initialize(); err != nil {
		log.Printf("Warning: Client initialization failed: %v", err)
	}

	// Health check
	health, err := client.HealthCheck()
	if err != nil {
		log.Printf("Health check failed: %v", err)
	} else {
		fmt.Printf("Health: %v\n", health)
	}

	// Manual ingestion
	event, err := client.Ingest(
		map[string]interface{}{
			"event_type": "login",
			"user_id":    "test_user",
			"ip_address": "1.2.3.4",
			"status":     "success",
		},
		map[string]string{"source": "example"},
	)
	if err != nil {
		log.Printf("Failed to ingest event: %v", err)
	} else {
		fmt.Printf("Event created: %s\n", event.ID)

		// Get decision
		decision, err := client.GetDecision(event.ID)
		if err != nil {
			log.Printf("Failed to get decision: %v", err)
		} else {
			fmt.Printf("Decision: %s - %s\n", decision.Verdict, decision.Reason)
		}
	}

	// Test with Gin middleware
	r := gin.Default()
	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{
		Mode:         "async",
		ExcludePaths: []string{"/health"},
	}))

	r.GET("/", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"message": "Hello, World!",
		})
	})

	r.GET("/protected", func(c *gin.Context) {
		decision, _ := c.Get("argos_decision")
		if d, ok := decision.(*models.Decision); ok {
			c.JSON(200, gin.H{
				"verdict": d.Verdict,
				"reason":  d.Reason,
			})
		} else {
			c.JSON(200, gin.H{
				"verdict": "allow",
				"reason":  "no_decision",
			})
		}
	})

	// Argos admin: spec validator status
	r.GET("/api/argos/spec-status", func(c *gin.Context) {
		sv := client.SpecValidator()
		var lastFetch string
		if t := sv.LastFetch(); !t.IsZero() {
			lastFetch = t.UTC().Format(time.RFC3339)
		}
		c.JSON(200, gin.H{
			"loaded":      sv.IsLoaded(),
			"last_fetch":  lastFetch,
			"ttl_seconds": int(sv.TTL().Seconds()),
			"path_count":  sv.PathCount(),
		})
	})

	// Argos admin: run a manual spec validation
	r.POST("/api/argos/validate", func(c *gin.Context) {
		var body struct {
			Method string `json:"method"`
			Path   string `json:"path"`
			Body   string `json:"body"`
		}
		_ = c.BindJSON(&body)
		if body.Method == "" {
			body.Method = "GET"
		}
		if body.Path == "" {
			body.Path = "/"
		}
		result, err := client.SpecValidator().Validate(body.Method, body.Path, nil, nil, []byte(body.Body))
		if err != nil || result == nil {
			c.JSON(200, gin.H{"skipped": true, "reason": "spec not loaded"})
			return
		}
		c.JSON(200, result)
	})

	fmt.Println("Starting server on :8080...")
	r.Run(":8080")
}
