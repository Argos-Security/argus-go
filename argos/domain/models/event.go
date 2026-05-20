// Package models holds the public data shapes.
package models

import "strings"

// Event represents an event sent to / returned by Argos.
type Event struct {
	ID             string                 `json:"id,omitempty"`
	EventID        string                 `json:"event_id,omitempty"`
	SessionID      string                 `json:"session_id,omitempty"`
	EnvironmentID  string                 `json:"environment_id,omitempty"`
	Time           string                 `json:"time,omitempty"`
	Signal         string                 `json:"signal,omitempty"`
	Verdict        *Verdict               `json:"verdict,omitempty"`
	Payload        map[string]interface{} `json:"payload,omitempty"`
	Session        *Session               `json:"session,omitempty"`
	Environment    map[string]interface{} `json:"environment,omitempty"`
	Decision       *Decision              `json:"decision,omitempty"`
	Investigations []Investigation        `json:"investigations,omitempty"`
	AnomalyScore   float64                `json:"anomaly_score,omitempty"`
}

// GetVerdict returns the normalised upper-cased verdict.
// Checks (in order): Signal → Decision.Verdict.
func (e *Event) GetVerdict() string {
	raw := e.Signal
	if raw == "" && e.Decision != nil {
		raw = e.Decision.Verdict
	}
	return strings.ToUpper(raw)
}

// IsBlocked reports whether the event carries a BLOCK verdict.
func (e *Event) IsBlocked() bool { return e.GetVerdict() == "BLOCK" }

// Verdict is the detailed verdict from the backend.
type Verdict struct {
	ExecutiveSummary     string  `json:"ExecutiveSummary"`
	ThreatClassification string  `json:"ThreatClassification"`
	Severity             int     `json:"Severity"`
	RecommendedAction    string  `json:"RecommendedAction"`
	Model                string  `json:"Model"`
	Confidence           float64 `json:"Confidence"`
}

// Session represents a user session.
type Session struct {
	ID            string `json:"id"`
	IdentityID    string `json:"identity_id"`
	EnvironmentID string `json:"environment_id"`
	StartedAt     string `json:"started_at"`
	EndedAt       string `json:"ended_at,omitempty"`
	UserAgent     string `json:"user_agent,omitempty"`
	IPAddress     string `json:"ip_address,omitempty"`
}

// Investigation represents an investigation created by Argos.
type Investigation struct {
	ID        string                 `json:"id"`
	EventID   string                 `json:"event_id"`
	Status    string                 `json:"status"`
	CreatedAt string                 `json:"created_at"`
	Findings  map[string]interface{} `json:"findings,omitempty"`
}

// BlocklistEntry represents an entry in the blocklist.
type BlocklistEntry struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	Value         string `json:"value"`
	Reason        string `json:"reason"`
	BlockedAt     string `json:"blocked_at"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	EnvironmentID string `json:"environment_id"`
}

func (e *BlocklistEntry) IsIP() bool   { return e.Type == "ip" }
func (e *BlocklistEntry) IsUser() bool { return e.Type == "user" }

// BlockStatus represents an access-check aggregate.
type BlockStatus struct {
	IPBlocked   bool
	IPReason    string
	UserBlocked bool
	UserReason  string
	Blocked     bool
	BlockReason string
}
