// Package events fills env_id / client_ip / externalID from payload + config.
package events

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
