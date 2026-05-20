package models

import "fmt"

// Decision is a security verdict from Argos.
type Decision struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

func (d *Decision) IsAllowed() bool { return d.Verdict == "allow" }
func (d *Decision) IsBlocked() bool { return d.Verdict == "block" }
func (d *Decision) IsPending() bool { return d.Verdict == "pending" }

// ValidVerdicts is the set of valid verdict values.
var ValidVerdicts = map[string]bool{"allow": true, "block": true, "pending": true}

// InvalidVerdictError is returned when an invalid verdict is provided.
type InvalidVerdictError struct{ Verdict string }

func (e *InvalidVerdictError) Error() string {
	return fmt.Sprintf("Invalid verdict '%s'. Must be one of: allow, block, pending", e.Verdict)
}
