/*
argos Models - Decision

Package models provides data models for the argos SDK.
*/
package models

import "fmt"

// Decision represents a decision/verdict from argos
type Decision struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

// IsAllowed returns true if the verdict is allow
func (d *Decision) IsAllowed() bool {
	return d.Verdict == "allow"
}

// IsBlocked returns true if the verdict is block
func (d *Decision) IsBlocked() bool {
	return d.Verdict == "block"
}

// IsPending returns true if the verdict is pending
func (d *Decision) IsPending() bool {
	return d.Verdict == "pending"
}

// ValidVerdicts is the set of valid verdict values
var ValidVerdicts = map[string]bool{
	"allow":   true,
	"block":  true,
	"pending": true,
}

// InvalidVerdictError is returned when an invalid verdict is provided
type InvalidVerdictError struct {
	Verdict string
}

func (e *InvalidVerdictError) Error() string {
	return fmt.Sprintf("Invalid verdict '%s'. Must be one of: allow, block, pending", e.Verdict)
}