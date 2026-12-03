// Package events fills env_id / client_ip / externalID from payload + config
// and normalises caller payloads into the v2 event shape the ingestion
// parser requires.
package events

import (
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/validation"
)

// SchemaVersion is the only event schema the ingestion service parses.
const SchemaVersion = 2

// NormalizeMetadata fills in env_id, client_ip, externalID, userAgent from
// the payload + a default environment_id. Pure.
func NormalizeMetadata(
	payload map[string]interface{},
	metadata map[string]string,
	environmentID string,
) map[string]string {
	m := make(map[string]string)
	for k, v := range metadata {
		m[k] = v
	}

	if m["client_ip"] == "" {
		if m["ipAddress"] != "" {
			m["client_ip"] = m["ipAddress"]
		} else if ip, ok := payload["ip_address"].(string); ok {
			m["client_ip"] = ip
		} else if ip, ok := payload["client_ip"].(string); ok {
			m["client_ip"] = ip
		} else if actor, ok := payload["actor"].(map[string]interface{}); ok {
			if ip, ok := actor["ip"].(string); ok {
				m["client_ip"] = ip
			}
		}
	}

	if m["env_id"] == "" && environmentID != "" {
		m["env_id"] = environmentID
	}

	if m["externalID"] == "" && m["external_id"] == "" {
		userID := "anonymous"
		if uid, ok := payload["user_id"].(string); ok && uid != "" {
			userID = uid
		} else if actor, ok := payload["actor"].(map[string]interface{}); ok {
			if uid, ok := actor["user_id"].(string); ok && uid != "" {
				userID = uid
			}
		}
		m["externalID"] = userID
	}

	return m
}

func validationErr(field, message string) *validation.ValidationError {
	return &validation.ValidationError{
		Message: field + " " + message,
		Errors:  []validation.FieldError{{Field: field, Message: message}},
	}
}

// NormalizeEventPayload converts either the ergonomic flat event
// ({"event_type": "login", ...}) or an already-v2 event into:
//
//	{schema_version: 2, event: {type, method, path, timestamp},
//	 actor: {ip, user_id, ua}, data: {...}}
//
// It never mutates the caller's map. Missing event.type or actor.ip cannot be
// defaulted safely and return a ValidationError naming the field.
func NormalizeEventPayload(payload map[string]interface{}, defaultClientIP string) (map[string]interface{}, error) {
	if payload == nil {
		return nil, validationErr("payload", "must be an object")
	}

	var event map[string]interface{}
	var actor map[string]interface{}
	var data map[string]interface{}
	var performance interface{}

	if rawEvent, ok := payload["event"].(map[string]interface{}); ok {
		event = copyMap(rawEvent)
		actor = copyMap(asMap(payload["actor"]))
		data = copyMap(asMap(payload["data"]))
		performance = payload["performance"]
	} else {
		eventType, _ := payload["event_type"].(string)
		if eventType == "" {
			eventType, _ = payload["type"].(string)
		}
		if eventType == "" {
			if s, ok := payload["event"].(string); ok {
				eventType = s
			}
		}
		method, _ := payload["method"].(string)
		if method == "" {
			method = "POST"
		}
		path, _ := payload["path"].(string)
		if path == "" {
			path = "/"
		}
		event = map[string]interface{}{"type": eventType, "method": method, "path": path}

		utils := func(keys ...string) string {
			for _, key := range keys {
				if v, ok := payload[key].(string); ok && v != "" {
					return v
				}
			}
			return ""
		}
		actor = map[string]interface{}{
			"ip":      utils("ip_address", "client_ip", "ip"),
			"user_id": utils("user_id"),
			"ua":      utils("user_agent"),
		}
		data = copyMap(asMap(payload["data"]))
		for _, key := range []string{"query", "headers", "body", "body_encoding"} {
			if _, exists := data[key]; !exists {
				if v, ok := payload[key]; ok {
					data[key] = v
				}
			}
		}
		performance = payload["performance"]
	}

	if eventType, _ := event["type"].(string); eventType == "" {
		return nil, validationErr("event.type", "is required (set event_type or event.type)")
	}
	if method, _ := event["method"].(string); method == "" {
		event["method"] = "POST"
	}
	if path, _ := event["path"].(string); path == "" {
		event["path"] = "/"
	}
	if ts, _ := event["timestamp"].(string); ts == "" {
		event["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	}

	ip, _ := actor["ip"].(string)
	if ip == "" {
		ip = defaultClientIP
	}
	if ip == "" {
		return nil, validationErr("actor.ip", "is required (set client_ip, ip_address, or actor.ip)")
	}
	actor["ip"] = ip
	if uid, _ := actor["user_id"].(string); uid == "" {
		actor["user_id"] = "anonymous"
	}
	if ua, _ := actor["ua"].(string); ua == "" {
		actor["ua"] = ""
	}

	out := map[string]interface{}{
		"schema_version": SchemaVersion,
		"event":          event,
		"actor":          actor,
		"data":           data,
	}
	if performance != nil {
		out["performance"] = performance
	}
	return out, nil
}

func asMap(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	return nil
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
