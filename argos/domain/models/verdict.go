package models

import "strings"

// Verdict constants used across the SDK.
const (
	VerdictAllow = "ALLOW"
	VerdictBlock = "BLOCK"
	VerdictFlag  = "FLAG"
)

// IsBlockVerdict reports whether `raw` (any casing) is BLOCK.
func IsBlockVerdict(raw string) bool {
	return strings.EqualFold(raw, "block")
}
