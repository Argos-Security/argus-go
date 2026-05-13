/*
argos SDK - Example

Demonstrates how to use the argos SDK in a Go application.
*/
package main

import (
	"fmt"
	"log"

	"gitlab.com/argossecops/argos-go/argos"
	"gitlab.com/argossecops/argos-go/argos/models"
	"gitlab.com/argossecops/argos-go/middleware"

	"github.com/gin-gonic/gin"
)

func main() {
	// Create client
	client, err := argos.NewClient(
		"ARGOS_env_abe8c6e7542cf37b156cbca333c1d190f11bedd031e567aa0bbf091718d0526c",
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

	fmt.Println("Starting server on :8080...")
	r.Run(":8080")
}
