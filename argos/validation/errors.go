package validation

import (
	"fmt"
	"strings"
)

type ValidationError struct {
	Message string
	Errors  []FieldError
}

func NewValidationError(errs []FieldError) *ValidationError {
	return &ValidationError{
		Message: formatMessage(len(errs)),
		Errors:  errs,
	}
}

func NewValidationErrorFromResult(result *ValidationResult) *ValidationError {
	return NewValidationError(result.Errors)
}

func (e *ValidationError) Error() string {
	if len(e.Errors) == 0 {
		return e.Message
	}
	var msgs []string
	for _, err := range e.Errors {
		msgs = append(msgs, fmt.Sprintf("%s %s", err.Field, err.Message))
	}
	return fmt.Sprintf("validation failed (%d errors): %s", len(e.Errors), strings.Join(msgs, ", "))
}

func formatMessage(count int) string {
	if count == 1 {
		return "1 validation error"
	}
	return fmt.Sprintf("%d validation errors", count)
}