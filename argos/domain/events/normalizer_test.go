package events

import (
	"strings"
	"testing"
)

func TestNormalizeEventPayload_Flat(t *testing.T) {
	out, err := NormalizeEventPayload(map[string]interface{}{
		"event_type": "login",
		"user_id":    "user123",
		"status":     "success",
		"ip_address": "203.0.113.7",
	}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["schema_version"] != SchemaVersion {
		t.Errorf("schema_version = %v, want %d", out["schema_version"], SchemaVersion)
	}
	event := out["event"].(map[string]interface{})
	if event["type"] != "login" || event["method"] != "POST" || event["path"] != "/" {
		t.Errorf("event = %#v", event)
	}
	if event["timestamp"] == "" {
		t.Error("timestamp was not defaulted")
	}
	actor := out["actor"].(map[string]interface{})
	if actor["ip"] != "203.0.113.7" {
		t.Errorf("actor.ip = %v", actor["ip"])
	}
	if actor["user_id"] != "user123" {
		t.Errorf("actor.user_id = %v", actor["user_id"])
	}
}

func TestNormalizeEventPayload_UsesDefaultClientIP(t *testing.T) {
	out, err := NormalizeEventPayload(map[string]interface{}{"event_type": "login"}, "198.51.100.9")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["actor"].(map[string]interface{})["ip"] != "198.51.100.9" {
		t.Errorf("actor.ip = %v", out["actor"].(map[string]interface{})["ip"])
	}
}

func TestNormalizeEventPayload_MissingType(t *testing.T) {
	_, err := NormalizeEventPayload(map[string]interface{}{"user_id": "u", "ip_address": "1.2.3.4"}, "")
	if err == nil || !strings.Contains(err.Error(), "event.type") {
		t.Fatalf("want event.type error, got %v", err)
	}
}

func TestNormalizeEventPayload_MissingActorIP(t *testing.T) {
	_, err := NormalizeEventPayload(map[string]interface{}{"event_type": "login"}, "")
	if err == nil || !strings.Contains(err.Error(), "actor.ip") {
		t.Fatalf("want actor.ip error, got %v", err)
	}
}

func TestNormalizeEventPayload_V2Passthrough(t *testing.T) {
	in := map[string]interface{}{
		"schema_version": 2,
		"event": map[string]interface{}{
			"type": "http_request", "method": "GET",
			"path": "/api/todos", "timestamp": "2026-01-02T03:04:05Z",
		},
		"actor":       map[string]interface{}{"ip": "203.0.113.8", "user_id": "u"},
		"data":        map[string]interface{}{"query": map[string]interface{}{"a": "1"}},
		"performance": map[string]interface{}{"status_code": 200},
	}
	out, err := NormalizeEventPayload(in, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	e := out["event"].(map[string]interface{})
	if e["method"] != "GET" || e["path"] != "/api/todos" {
		t.Errorf("event = %#v", e)
	}
	if out["performance"].(map[string]interface{})["status_code"] != 200 {
		t.Errorf("performance lost: %#v", out["performance"])
	}
	// Caller's map must not be mutated.
	if _, ok := in["schema_version"]; !ok || in["event"].(map[string]interface{})["type"] != "http_request" {
		t.Error("input was mutated")
	}
}

func TestNormalizeMetadata_ClientIPPrecedence(t *testing.T) {
	m := NormalizeMetadata(
		map[string]interface{}{"actor": map[string]interface{}{"ip": "10.0.0.1", "user_id": "u"}},
		nil, "env",
	)
	if m["client_ip"] != "10.0.0.1" || m["externalID"] != "u" || m["env_id"] != "env" {
		t.Errorf("metadata = %#v", m)
	}
}
