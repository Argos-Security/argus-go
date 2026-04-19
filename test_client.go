//go:build ignore

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Jidar0x0/argus-go/argus"
)

func main() {
	client, err := argus.NewClient(
		os.Getenv("JIDAR_API_KEY"),
		argus.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	fmt.Println("=== Argus Go SDK Test ===")

	// Test health
	health, err := client.HealthCheck()
	fmt.Printf("Health: %v\n", health)

	// Test normal request
	fmt.Println("\n--- Test 1: Normal request ---")
	event, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request",
		"method":     "GET",
		"path":       "/test",
		"user_id":    "test",
		"ip_address": "1.2.3.4",
	}, map[string]string{
		"externalID": "test-user",
	})
	fmt.Printf("Event ID: %s, Signal: %s\n", event.ID, event.Signal)
	if event.Decision != nil {
		fmt.Printf("Decision: Verdict=%s, Reason=%s\n", event.Decision.Verdict, event.Decision.Reason)
	}

	// Test suspicious request (should block)
	fmt.Println("\n--- Test 2: Suspicious request (SQLi) ---")
	event2, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request",
		"method":     "GET",
		"path":       "/test?id=1'OR'1'='1",
		"user_id":    "test",
		"ip_address": "1.2.3.4",
	}, map[string]string{
		"externalID": "test-user",
	})
	fmt.Printf("Event ID: %s, Signal: %s\n", event2.ID, event2.Signal)
	if event2.Decision != nil {
		fmt.Printf("Decision: Verdict=%s, Reason=%s\n", event2.Decision.Verdict, event2.Decision.Reason)
	}

	// Test XSS request
	fmt.Println("\n--- Test 3: XSS request ---")
	event3, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request",
		"method":     "POST",
		"path":       "/comment",
		"body":       "<script>alert('xss')</script>",
		"user_id":    "test",
		"ip_address": "1.2.3.4",
	}, map[string]string{
		"externalID": "test-user",
	})
	fmt.Printf("Event ID: %s, Signal: %s\n", event3.ID, event3.Signal)
	if event3.Decision != nil {
		fmt.Printf("Decision: Verdict=%s, Reason=%s\n", event3.Decision.Verdict, event3.Decision.Reason)
	}
}
