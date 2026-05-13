package validation

type ValidationResult struct {
	Errors []FieldError
}

func (v *ValidationResult) HasErrors() bool {
	return len(v.Errors) > 0
}

func (v *ValidationResult) Count() int {
	return len(v.Errors)
}

func (v *ValidationResult) ToValidationError() *ValidationError {
	if !v.HasErrors() {
		return nil
	}
	return NewValidationErrorFromResult(v)
}

type FieldError struct {
	Field   string
	Message string
}