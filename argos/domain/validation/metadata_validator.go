package validation

import (
	"fmt"
	"net"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
)

// ─── Custom-tag validators ───────────────────────────────────────────────

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validateIPOrEmpty(fl validator.FieldLevel) bool {
	v := fl.Field().String()
	if v == "" {
		return true
	}
	return net.ParseIP(v) != nil
}

func validateUUIDOrEmpty(fl validator.FieldLevel) bool {
	v := fl.Field().String()
	if v == "" {
		return true
	}
	return uuidRegex.MatchString(v)
}

func validateRFC3339(fl validator.FieldLevel) bool {
	v := fl.Field().String()
	if v == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339, v)
	return err == nil
}

// ─── Shape ──────────────────────────────────────────────────────────────

// IngestMetadata is the validated shape of the metadata sent to /ingest.
type IngestMetadata struct {
	ExternalID string `validate:"required,min=1,max=512"`
	EnvID      string `validate:"omitempty,uuid_or_empty"`
	ClientIP   string `validate:"omitempty,ip_or_empty"`
	SessionID  string `validate:"omitempty,min=1,max=256"`
	UserAgent  string `validate:"omitempty,max=1024"`
	Timestamp  string `validate:"omitempty,rfc3339"`
}

// ─── Result + error types ───────────────────────────────────────────────

type FieldError struct {
	Field   string
	Message string
}

type ValidationResult struct {
	Errors []FieldError
}

func (v *ValidationResult) HasErrors() bool { return len(v.Errors) > 0 }
func (v *ValidationResult) Count() int      { return len(v.Errors) }

type ValidationError struct {
	Message string
	Errors  []FieldError
}

func (e *ValidationError) Error() string {
	if len(e.Errors) == 0 {
		return e.Message
	}
	parts := make([]string, 0, len(e.Errors))
	for _, fe := range e.Errors {
		parts = append(parts, fmt.Sprintf("%s %s", fe.Field, fe.Message))
	}
	return fmt.Sprintf("validation failed (%d errors): %s",
		len(e.Errors), strings.Join(parts, ", "))
}

func (v *ValidationResult) ToValidationError() *ValidationError {
	if !v.HasErrors() {
		return nil
	}
	return &ValidationError{
		Message: fmt.Sprintf("%d validation errors", len(v.Errors)),
		Errors:  v.Errors,
	}
}

// ─── Public API ────────────────────────────────────────────────────────

var validate *validator.Validate

func init() {
	validate = validator.New()
	_ = validate.RegisterValidation("ip_or_empty", validateIPOrEmpty)
	_ = validate.RegisterValidation("uuid_or_empty", validateUUIDOrEmpty)
	_ = validate.RegisterValidation("rfc3339", validateRFC3339)
}

// ValidateMetadata runs the IngestMetadata struct-tag checks against a map.
func ValidateMetadata(metadata map[string]string) *ValidationResult {
	if metadata == nil {
		metadata = map[string]string{}
	}
	m := IngestMetadata{
		ExternalID: metadata["externalID"],
		EnvID:      metadata["env_id"],
		ClientIP:   metadata["client_ip"],
		SessionID:  metadata["sessionID"],
		UserAgent:  metadata["userAgent"],
		Timestamp:  metadata["timestamp"],
	}
	err := validate.Struct(m)
	if err == nil {
		return &ValidationResult{}
	}
	result := &ValidationResult{}
	for _, e := range err.(validator.ValidationErrors) {
		result.Errors = append(result.Errors, FieldError{
			Field:   strings.ToLower(e.Field()),
			Message: messageFor(e),
		})
	}
	return result
}

func messageFor(e validator.FieldError) string {
	switch e.Tag() {
	case "required":
		return "cannot be empty"
	case "min":
		if e.Field() == "ExternalID" {
			return "must be at least 1 character"
		}
		return "too short"
	case "max":
		return "exceeds maximum length"
	case "uuid_or_empty":
		return "must be a valid UUID"
	case "ip_or_empty":
		return "invalid IP address format"
	case "rfc3339":
		return "must be a valid RFC3339 datetime"
	default:
		return "invalid value"
	}
}

// GetFieldName extracts a json-tag field name (kept for backwards compat).
func GetFieldName(field reflect.StructField) string {
	jsonTag := field.Tag.Get("json")
	if jsonTag != "" && jsonTag != "-" {
		return strings.Split(jsonTag, ",")[0]
	}
	return field.Name
}
