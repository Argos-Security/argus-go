package validation

import (
	"reflect"
	"strings"

	"github.com/go-playground/validator/v10"
)

var validate *validator.Validate

func init() {
	validate = validator.New()

	validate.RegisterValidation("ip_or_empty", validateIPOrEmpty)
	validate.RegisterValidation("uuid_or_empty", validateUUIDOrEmpty)
	validate.RegisterValidation("rfc3339", validateRFC3339)
}

func ValidateMetadata(metadata map[string]string) *ValidationResult {
	if metadata == nil {
		metadata = make(map[string]string)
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
			Field:   normalizeFieldName(e.Field()),
			Message: getErrorMessage(e),
		})
	}

	return result
}

func normalizeFieldName(name string) string {
	return strings.ToLower(name)
}

func getErrorMessage(e validator.FieldError) string {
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

func Validate(s interface{}) error {
	return validate.Struct(s)
}

func ConvertErrors(errs []FieldError) *ValidationError {
	return NewValidationError(errs)
}

func MapValidationResult(result *ValidationResult) *ValidationError {
	if !result.HasErrors() {
		return nil
	}
	return NewValidationErrorFromResult(result)
}

func IsValidationError(err error) bool {
	if err == nil {
		return false
	}
	_, ok := err.(*ValidationError)
	return ok
}

func GetValidationErrors(err error) []FieldError {
	if ve, ok := err.(*ValidationError); ok {
		return ve.Errors
	}
	return nil
}

func FromValidatorError(err error) *ValidationError {
	if err == nil {
		return nil
	}
	ve, ok := err.(validator.ValidationErrors)
	if !ok {
		return nil
	}
	result := &ValidationResult{}
	for _, e := range ve {
		result.Errors = append(result.Errors, FieldError{
			Field:   normalizeFieldName(e.Field()),
			Message: getErrorMessage(e),
		})
	}
	return NewValidationErrorFromResult(result)
}

func NewValidationResult() *ValidationResult {
	return &ValidationResult{Errors: make([]FieldError, 0)}
}

func (v *ValidationResult) Add(field, message string) {
	v.Errors = append(v.Errors, FieldError{Field: field, Message: message})
}

func (v *ValidationResult) AddFieldError(fe FieldError) {
	v.Errors = append(v.Errors, fe)
}

func (v *ValidationResult) IsValid() bool {
	return len(v.Errors) == 0
}

func (v *ValidationResult) ToFieldErrors() []FieldError {
	return v.Errors
}

func (v *ValidationResult) ToMap() map[string]interface{} {
	m := make(map[string]interface{})
	m["code"] = "VALIDATION_ERROR"
	m["message"] = formatMessage(len(v.Errors))
	var errList []map[string]string
	for _, e := range v.Errors {
		errList = append(errList, map[string]string{
			"field":   e.Field,
			"message": e.Message,
		})
	}
	m["errors"] = errList
	return m
}

type Validator interface {
	Validate(interface{}) error
}

func RegisterCustomValidator(tag string, fn validator.Func) error {
	return validate.RegisterValidation(tag, fn)
}

func GetFieldName(field reflect.StructField) string {
	jsonTag := field.Tag.Get("json")
	if jsonTag != "" && jsonTag != "-" {
		parts := strings.Split(jsonTag, ",")
		return parts[0]
	}
	return field.Name
}