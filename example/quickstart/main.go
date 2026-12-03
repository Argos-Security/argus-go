// Command quickstart runs against the local fake gateway.
//
//	ARGOS_API_KEY=test-key \
//	ARGOS_ENVIRONMENT_ID=11111111-1111-1111-1111-111111111111 \
//	ARGOS_BASE_URL=http://127.0.0.1:19090 \
//	go run ./example/quickstart
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Argos-Security/argus-go/argos"
)

func main() {
	client, err := argos.NewClient(
		os.Getenv("ARGOS_API_KEY"),
		argos.WithBaseURL(os.Getenv("ARGOS_BASE_URL")),
		argos.WithEnvironmentID(os.Getenv("ARGOS_ENVIRONMENT_ID")),
		argos.WithFlushInterval(0),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	allowed, err := client.Ingest(map[string]interface{}{
		"event_type": "login",
		"user_id":    "user123",
		"client_ip":  "203.0.113.7",
		"status":     "success",
	}, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("allowed event: id=%s verdict=%s score=%.2f\n", allowed.ID, allowed.GetVerdict(), allowed.AnomalyScore)

	blocked, err := client.Ingest(map[string]interface{}{
		"event_type": "http_request",
		"method":     "POST",
		"path":       "/comments",
		"user_id":    "user123",
		"client_ip":  "203.0.113.7",
		"data":       map[string]interface{}{"body": "<script>alert(1)</script>"},
	}, nil)
	if err != nil {
		log.Fatal(err)
	}
	reason := ""
	if blocked.Decision != nil {
		reason = blocked.Decision.Reason
	}
	fmt.Printf("malicious event: id=%s verdict=%s reason=%s\n", blocked.ID, blocked.GetVerdict(), reason)
}
