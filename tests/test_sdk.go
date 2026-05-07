//go:build ignore
// +build ignore

package main

import (
	"fmt"
	"log"

	"gitlab.com/argossecops/argus-go/argos"
)

func main() {
	// Create client
	client, err := argos.NewClient(
		"ARGOS_env_d25a92903960894f98cb94a1f535ab372b2ec44371900f73938b740c56ecd55e",
		argos.WithBaseURL("http://localhost:7656"),
		argos.WithMaxRetries(3),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}
	defer client.Close()

	fmt.Println("=== Testing Go SDK ===")
	fmt.Println()

	// Test 1: Health Check
	fmt.Println("1. Health Check:")
	health, err := client.HealthCheck()
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Connected: %v\n", health["status"])
	}

	// Test 2: Ingest Event (success)
	fmt.Println()
	fmt.Println("2. Ingest Success Event:")
	event, err := client.Ingest(
		map[string]interface{}{
			"event_type": "login",
			"user_id":    "go_test_user",
			"ip_address": "192.168.1.1",
			"status":     "success",
		},
		map[string]string{
			"source":     "go_sdk_test",
			"externalID": "go_test_success",
		},
	)
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Event ID: %s\n", event.ID)
	}

	// Test 3: Get Decision
	fmt.Println()
	fmt.Println("3. Get Decision:")
	decision, err := client.GetDecision(event.ID)
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Verdict: %s\n", decision.Verdict)
		fmt.Printf("   ✓ Reason: %s\n", decision.Reason)
	}

	// Test 4: Ingest Failed Event
	fmt.Println()
	fmt.Println("4. Ingest Failed Event:")
	event2, err := client.Ingest(
		map[string]interface{}{
			"event_type": "login",
			"user_id":    "go_test_user",
			"ip_address": "192.168.1.1",
			"status":     "failed",
		},
		map[string]string{
			"source":     "go_sdk_test",
			"externalID": "go_test_failed",
		},
	)
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Event ID: %s\n", event2.ID)
	}

	// Test 5: Get Decision for failed
	fmt.Println()
	fmt.Println("5. Get Decision for failed event:")
	decision2, err := client.GetDecision(event2.ID)
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Verdict: %s\n", decision2.Verdict)
		fmt.Printf("   ✓ Reason: %s\n", decision2.Reason)
	}

	// Test 6: Batch Ingest
	fmt.Println()
	fmt.Println("6. Batch Ingest:")
	events, err := client.IngestBatch(
		[]map[string]interface{}{
			{"event_type": "request", "path": "/api/test1", "status": "success"},
			{"event_type": "request", "path": "/api/test2", "status": "success"},
			{"event_type": "request", "path": "/api/test3", "status": "success"},
		},
		[]map[string]string{
			{"source": "go_sdk_test", "externalID": "batch_1"},
			{"source": "go_sdk_test", "externalID": "batch_2"},
			{"source": "go_sdk_test", "externalID": "batch_3"},
		},
	)
	if err != nil {
		fmt.Printf("   ✗ Failed: %v\n", err)
	} else {
		fmt.Printf("   ✓ Created %d events\n", len(events))
	}

	fmt.Println()
	fmt.Println("=== All Tests Complete ===")
}
