/*
argos Utils - Errors

Package utils provides utility functions for the argos SDK.
*/
package utils

import (
	"fmt"

	"gitlab.com/argossecops/argos-go/argos/validation"
)

// ArgosError is the base error type
type ArgosError struct {
	Message string
}

func (e *ArgosError) Error() string {
	return e.Message
}

// ArgosAPIError represents API errors
type ArgosAPIError struct {
	Message    string
	StatusCode int
	Response   string
}

func (e *ArgosAPIError) Error() string {
	return fmt.Sprintf("%s (status: %d)", e.Message, e.StatusCode)
}

// ArgosAuthenticationError represents auth errors
type ArgosAuthenticationError struct {
	*ArgosAPIError
}

// NewArgosAuthenticationError creates a new authentication error
func NewArgosAuthenticationError(message string, statusCode int, response string) *ArgosAuthenticationError {
	return &ArgosAuthenticationError{
		ArgosAPIError: &ArgosAPIError{
			Message:    message,
			StatusCode: statusCode,
			Response:   response,
		},
	}
}

// ArgosRateLimitError represents rate limit errors
type ArgosRateLimitError struct {
	*ArgosAPIError
	RetryAfter float64
}

// NewArgosRateLimitError creates a new rate limit error
func NewArgosRateLimitError(message string, statusCode int, response string, retryAfter float64) *ArgosRateLimitError {
	return &ArgosRateLimitError{
		ArgosAPIError: &ArgosAPIError{
			Message:    message,
			StatusCode: statusCode,
			Response:   response,
		},
		RetryAfter: retryAfter,
	}
}

// ArgosTimeoutError represents timeout errors
type ArgosTimeoutError struct {
	Message string
}

func (e *ArgosTimeoutError) Error() string {
	return e.Message
}

// NewArgosTimeoutError creates a new timeout error
func NewArgosTimeoutError(message string) *ArgosTimeoutError {
	return &ArgosTimeoutError{Message: message}
}

// ArgosCircuitOpenError represents circuit breaker open state
type ArgosCircuitOpenError struct {
	Message string
}

func (e *ArgosCircuitOpenError) Error() string {
	if e.Message == "" {
		return "Circuit breaker is open"
	}
	return e.Message
}

// NewArgosCircuitOpenError creates a new circuit open error
func NewArgosCircuitOpenError(message string) *ArgosCircuitOpenError {
	return &ArgosCircuitOpenError{Message: message}
}

// ArgosValidationError represents validation errors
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

func (e *ArgosValidationError) HasErrors() bool {
	return len(e.Errors) > 0
}

func NewArgosValidationError(message string) *ArgosValidationError {
	return &ArgosValidationError{Message: message}
}

func NewArgosValidationErrorFromValidation(validationErr *validation.ValidationError) *ArgosValidationError {
	if validationErr == nil {
		return &ArgosValidationError{Message: "validation failed"}
	}
	errors := make([]ValidationFieldError, len(validationErr.Errors))
	for i, e := range validationErr.Errors {
		errors[i] = ValidationFieldError{Field: e.Field, Message: e.Message}
	}
	return &ArgosValidationError{
		Message: validationErr.Message,
		Errors:  errors,
	}
}

type ValidationFieldError struct {
	Field   string
	Message string
}

func (e *ArgosValidationError) ToMap() map[string]interface{} {
	m := make(map[string]interface{})
	m["code"] = "VALIDATION_ERROR"
	m["message"] = e.Message
	var errList []map[string]string
	for _, err := range e.Errors {
		errList = append(errList, map[string]string{
			"field":   err.Field,
			"message": err.Message,
		})
	}
	m["errors"] = errList
	return m
}