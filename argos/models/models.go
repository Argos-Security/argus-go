// Package models is a backwards-compat re-export shim. New code should
// import github.com/Argos-Security/argus-go/argos/domain/models directly.
package models

import "github.com/Argos-Security/argus-go/argos/domain/models"

// ─── Type aliases ──────────────────────────────────────────────────────
type (
	Event               = models.Event
	Verdict             = models.Verdict
	Session             = models.Session
	Investigation       = models.Investigation
	BlocklistEntry      = models.BlocklistEntry
	BlockStatus         = models.BlockStatus
	Decision            = models.Decision
	InvalidVerdictError = models.InvalidVerdictError
)

// ValidVerdicts is the legacy accessor.
var ValidVerdicts = models.ValidVerdicts
