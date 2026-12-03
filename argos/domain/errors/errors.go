// Package errors holds the Argos error hierarchy.
package errors

import "fmt"

// ArgosError is the base error type.
type ArgosError struct {
	Message string
}

func (e *ArgosError) Error() string { return e.Message }

// ArgosAPIError represents non-2xx API responses.
type ArgosAPIError struct {
	Message    string
	StatusCode int
	Response   string
}

func (e *ArgosAPIError) Error() string {
	return fmt.Sprintf("%s (status: %d)", e.Message, e.StatusCode)
}

// ArgosAuthenticationError is a 401.
type ArgosAuthenticationError struct {
	*ArgosAPIError
}

func NewAuthenticationError(msg string, status int, response string) *ArgosAuthenticationError {
	return &ArgosAuthenticationError{
		ArgosAPIError: &ArgosAPIError{Message: msg, StatusCode: status, Response: response},
	}
}

// ArgosRateLimitError is a 429.
type ArgosRateLimitError struct {
	*ArgosAPIError
	RetryAfter float64
}

func NewRateLimitError(msg string, status int, response string, retryAfter float64) *ArgosRateLimitError {
	return &ArgosRateLimitError{
		ArgosAPIError: &ArgosAPIError{Message: msg, StatusCode: status, Response: response},
		RetryAfter:    retryAfter,
	}
}

// ArgosTimeoutError represents network-level timeout.
type ArgosTimeoutError struct {
	Message string
}

func (e *ArgosTimeoutError) Error() string          { return e.Message }
func NewTimeoutError(msg string) *ArgosTimeoutError { return &ArgosTimeoutError{Message: msg} }

// ArgosCircuitOpenError signals that the breaker is open.
type ArgosCircuitOpenError struct {
	Message string
}

func (e *ArgosCircuitOpenError) Error() string {
	if e.Message == "" {
		return "Circuit breaker is open"
	}
	return e.Message
}

func NewCircuitOpenError(msg string) *ArgosCircuitOpenError {
	return &ArgosCircuitOpenError{Message: msg}
}

// ArgosValidationError carries field-level details.
type ArgosValidationError struct {
	Message string
	Errors  []ValidationFieldError
}

func (e *ArgosValidationError) Error() string {
	if e == nil {
		return ""
	}
	if len(e.Errors) == 0 {
		return e.Message
	}
	return fmt.Sprintf("validation failed (%d errors)", len(e.Errors))
}

func (e *ArgosValidationError) HasErrors() bool { return len(e.Errors) > 0 }

func NewValidationError(msg string) *ArgosValidationError {
	return &ArgosValidationError{Message: msg}
}

type ValidationFieldError struct {
	Field   string
	Message string
}

func (e *ArgosValidationError) ToMap() map[string]interface{} {
	m := map[string]interface{}{
		"code":    "VALIDATION_ERROR",
		"message": e.Message,
	}
	var list []map[string]string
	for _, err := range e.Errors {
		list = append(list, map[string]string{"field": err.Field, "message": err.Message})
	}
	m["errors"] = list
	return m
}
