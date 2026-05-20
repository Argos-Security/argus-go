// Package validation holds pure validators: OpenAPI + metadata.
package validation

// SdkValidationViolation describes a single spec-violation.
type SdkValidationViolation struct {
	Type     string `json:"type"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`
	Severity int    `json:"severity"`
}

// SdkValidationResult is the outcome of a single Validate() call.
type SdkValidationResult struct {
	Valid        bool                     `json:"valid"`
	RouteMatched bool                     `json:"route_matched"`
	MatchedPath  string                   `json:"matched_path,omitempty"`
	Violations   []SdkValidationViolation `json:"violations"`
}
