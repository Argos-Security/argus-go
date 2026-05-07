/*
argos Models - Event

Package models provides data models for the argos SDK.
*/
package models

// Event represents an event sent to argos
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

// GetVerdict returns the verdict as a string
func (e *Event) GetVerdict() string {
	if e.Signal != "" {
		return e.Signal
	}
	if e.Decision != nil {
		return e.Decision.Verdict
	}
	return ""
}

// Verdict represents the detailed verdict from the backend
type Verdict struct {
	ExecutiveSummary     string  `json:"ExecutiveSummary"`
	ThreatClassification string  `json:"ThreatClassification"`
	Severity             int     `json:"Severity"`
	RecommendedAction    string  `json:"RecommendedAction"`
	Model                string  `json:"Model"`
	Confidence           float64 `json:"Confidence"`
}

// Session represents a session
type Session struct {
	ID            string `json:"id"`
	IdentityID    string `json:"identity_id"`
	EnvironmentID string `json:"environment_id"`
	StartedAt     string `json:"started_at"`
	EndedAt       string `json:"ended_at,omitempty"`
	UserAgent     string `json:"user_agent,omitempty"`
	IPAddress     string `json:"ip_address,omitempty"`
}

// Investigation represents an investigation
type Investigation struct {
	ID        string                 `json:"id"`
	EventID   string                 `json:"event_id"`
	Status    string                 `json:"status"`
	CreatedAt string                 `json:"created_at"`
	Findings  map[string]interface{} `json:"findings,omitempty"`
}

// BlocklistEntry represents an entry in the blocklist
type BlocklistEntry struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	Value         string `json:"value"`
	Reason        string `json:"reason"`
	BlockedAt     string `json:"blocked_at"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	EnvironmentID string `json:"environment_id"`
}

// IsIP returns true if the entry is an IP block
func (e *BlocklistEntry) IsIP() bool {
	return e.Type == "ip"
}

// IsUser returns true if the entry is a user block
func (e *BlocklistEntry) IsUser() bool {
	return e.Type == "user"
}

// BlockStatus represents the result of an access check
type BlockStatus struct {
	IPBlocked    bool
	IPReason     string
	UserBlocked  bool
	UserReason   string
	Blocked     bool
	BlockReason string
}