package validation

import (
	"net"
	"testing"
	"time"
)

func TestValidateMetadata_Valid(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"env_id":     "d25a9290-3958-4089-a123-b2ec44371900",
		"client_ip":  "192.168.1.1",
		"sessionID":  "sess-abc123",
		"userAgent":  "Mozilla/5.0",
		"timestamp":  "2026-04-17T12:00:00Z",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("expected no errors, got: %v", result.Errors)
	}
}

func TestValidateMetadata_ValidIPv6(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"client_ip":  "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("expected no errors, got: %v", result.Errors)
	}
}

func TestValidateMetadata_MissingExternalID(t *testing.T) {
	metadata := map[string]string{}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for missing externalID")
	}

	if len(result.Errors) != 1 {
		t.Errorf("expected 1 error, got %d", len(result.Errors))
	}

	if result.Errors[0].Field != "externalid" {
		t.Errorf("expected field 'externalid', got '%s'", result.Errors[0].Field)
	}
}

func TestValidateMetadata_EmptyExternalID(t *testing.T) {
	metadata := map[string]string{
		"externalID": "",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for empty externalID")
	}
}

func TestValidateMetadata_InvalidUUID(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"env_id":     "not-a-valid-uuid",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for invalid UUID")
	}

	found := false
	for _, err := range result.Errors {
		if err.Field == "envid" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error for env_id field")
	}
}

func TestValidateMetadata_InvalidIP(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"client_ip":  "not-an-ip",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for invalid IP")
	}

	found := false
	for _, err := range result.Errors {
		if err.Field == "clientip" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error for client_ip field")
	}
}

func TestValidateMetadata_InvalidTimestamp(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"timestamp":  "2026-04-17",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for invalid timestamp")
	}

	found := false
	for _, err := range result.Errors {
		if err.Field == "timestamp" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error for timestamp field")
	}
}

func TestValidateMetadata_ExternalIDTooLong(t *testing.T) {
	metadata := map[string]string{
		"externalID": string(make([]byte, 513)),
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for externalID exceeding max length")
	}
}

func TestValidateMetadata_UserAgentTooLong(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"userAgent":  string(make([]byte, 1025)),
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for userAgent exceeding max length")
	}
}

func TestValidateMetadata_MultipleErrors(t *testing.T) {
	metadata := map[string]string{
		"client_ip": "invalid-ip",
		"env_id":    "not-uuid",
		"timestamp": "bad-date",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected multiple errors")
	}

	if len(result.Errors) < 3 {
		t.Errorf("expected at least 3 errors, got %d", len(result.Errors))
	}
}

func TestValidateMetadata_NilMetadata(t *testing.T) {
	result := ValidateMetadata(nil)
	if !result.HasErrors() {
		t.Error("expected errors for nil metadata (missing externalID)")
	}
}

func TestValidateMetadata_OptionalFieldsEmpty(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("expected no errors, got: %v", result.Errors)
	}
}

func TestValidateMetadata_SessionIDTooLong(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"sessionID":  string(make([]byte, 257)),
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected errors for sessionID exceeding max length")
	}
}

func TestValidateMetadata_ValidTimestamp(t *testing.T) {
	tests := []string{
		"2026-04-17T12:00:00Z",
		"2026-04-17T12:00:00+05:30",
		"2026-04-17T12:00:00-08:00",
		"2026-04-17T12:00:00.123Z",
	}

	for _, ts := range tests {
		metadata := map[string]string{
			"externalID": "user@example.com",
			"timestamp":  ts,
		}
		result := ValidateMetadata(metadata)
		if result.HasErrors() {
			t.Errorf("expected no error for timestamp '%s', got: %v", ts, result.Errors)
		}
	}
}

func TestValidateMetadata_EmptySessionID(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"sessionID":  "",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("expected no errors for empty sessionID (omitempty), got: %v", result.Errors)
	}
}

func TestValidateIPOrEmpty(t *testing.T) {
	tests := []struct {
		ip       string
		expected bool
	}{
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"255.255.255.255", true},
		{"::1", true},
		{"2001:0db8::1", true},
		{"", true},
		{"invalid", false},
		{"192.168.1.256", false},
		{"not-an-ip", false},
	}

	for _, tc := range tests {
		if tc.ip == "" {
			continue
		}
		result := net.ParseIP(tc.ip)
		if tc.expected && result == nil {
			t.Errorf("expected '%s' to be valid", tc.ip)
		}
		if !tc.expected && result != nil {
			t.Errorf("expected '%s' to be invalid", tc.ip)
		}
	}
}

func TestValidateUUIDOrEmpty(t *testing.T) {
	tests := []struct {
		uuid     string
		expected bool
	}{
		{"d25a9290-3958-4089-a123-b2ec44371900", true},
		{"00000000-0000-0000-0000-000000000000", true},
		{"", true},
		{"not-a-uuid", false},
		{"d25a92903958-4089-a123-b2ec44371900", false},
		{"d25a9290395804089a123b2ec44371900", false},
	}

	for _, tc := range tests {
		if tc.uuid == "" {
			continue
		}
		result := uuidRegex.MatchString(tc.uuid)
		if result != tc.expected {
			t.Errorf("expected '%s' to be %v, got %v", tc.uuid, tc.expected, result)
		}
	}
}

func TestValidateRFC3339(t *testing.T) {
	validTimes := []string{
		"2026-04-17T12:00:00Z",
		"2026-04-17T12:00:00+05:30",
		"2026-04-17T12:00:00-08:00",
		"2026-04-17T12:00:00.123Z",
	}

	invalidTimes := []string{
		"",
		"2026-04-17",
		"12:00:00",
		"17/04/2026",
		"2026-04-17 12:00:00",
		"not-a-time",
	}

	for _, ts := range validTimes {
		_, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			t.Errorf("expected '%s' to be valid RFC3339", ts)
		}
	}

	for _, ts := range invalidTimes {
		_, err := time.Parse(time.RFC3339, ts)
		if err == nil && ts != "" {
			t.Errorf("expected '%s' to be invalid RFC3339", ts)
		}
	}
}

func TestValidationResult_HasErrors(t *testing.T) {
	result := &ValidationResult{}
	if result.HasErrors() {
		t.Error("expected no errors initially")
	}

	result.Errors = append(result.Errors, FieldError{Field: "test", Message: "error"})
	if !result.HasErrors() {
		t.Error("expected errors after adding one")
	}
}

func TestValidationResult_Count(t *testing.T) {
	result := &ValidationResult{Errors: make([]FieldError, 5)}
	if result.Count() != 5 {
		t.Errorf("expected count 5, got %d", result.Count())
	}
}

func TestValidationResult_ToValidationError(t *testing.T) {
	result := &ValidationResult{Errors: []FieldError{
		{Field: "test1", Message: "error1"},
		{Field: "test2", Message: "error2"},
	}}

	err := result.ToValidationError()
	if err == nil {
		t.Error("expected ValidationError, got nil")
	}
	if len(err.Errors) != 2 {
		t.Errorf("expected 2 errors, got %d", len(err.Errors))
	}
}

func TestValidationResult_ToValidationError_NoErrors(t *testing.T) {
	result := &ValidationResult{}
	err := result.ToValidationError()
	if err != nil {
		t.Error("expected nil for no errors")
	}
}

func TestValidationResult_ToMap(t *testing.T) {
	result := &ValidationResult{Errors: []FieldError{
		{Field: "externalid", Message: "cannot be empty"},
	}}

	m := result.ToMap()
	if m["code"] != "VALIDATION_ERROR" {
		t.Errorf("expected code VALIDATION_ERROR, got %v", m["code"])
	}
	if m["message"] != "1 validation error" {
		t.Errorf("expected message '1 validation error', got %v", m["message"])
	}

	errors, ok := m["errors"].([]map[string]string)
	if !ok {
		t.Error("expected errors to be []map[string]string")
	}
	if len(errors) != 1 {
		t.Errorf("expected 1 error in map, got %d", len(errors))
	}
	if errors[0]["field"] != "externalid" || errors[0]["message"] != "cannot be empty" {
		t.Errorf("unexpected error content: %v", errors[0])
	}
}

func TestValidationResult_Add(t *testing.T) {
	result := &ValidationResult{}
	result.Add("field1", "message1")
	result.Add("field2", "message2")

	if len(result.Errors) != 2 {
		t.Errorf("expected 2 errors, got %d", len(result.Errors))
	}
}

func TestValidationResult_IsValid(t *testing.T) {
	result := &ValidationResult{}
	if !result.IsValid() {
		t.Error("expected valid for empty result")
	}

	result.Add("field", "message")
	if result.IsValid() {
		t.Error("expected invalid for non-empty result")
	}
}

func TestValidationResult_ToFieldErrors(t *testing.T) {
	expected := []FieldError{
		{Field: "f1", Message: "m1"},
		{Field: "f2", Message: "m2"},
	}
	result := &ValidationResult{Errors: expected}

	errors := result.ToFieldErrors()
	if len(errors) != 2 {
		t.Errorf("expected 2 errors, got %d", len(errors))
	}
	if errors[0].Field != "f1" || errors[1].Field != "f2" {
		t.Error("unexpected field values")
	}
}

func TestValidateMetadata_FromRawMetadata(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"env_id":     "d25a9290-3958-4089-a123-b2ec44371900",
		"client_ip":  "1.2.3.4",
		"sessionID":  "session-123",
		"userAgent":  "TestAgent/1.0",
		"timestamp":  "2026-05-08T10:00:00Z",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("unexpected validation errors: %v", result.Errors)
	}
}

func TestValidateMetadata_PartialMetadata(t *testing.T) {
	metadata := map[string]string{
		"externalID": "user@example.com",
		"client_ip":  "10.0.0.1",
	}

	result := ValidateMetadata(metadata)
	if result.HasErrors() {
		t.Errorf("unexpected validation errors: %v", result.Errors)
	}
}

func TestValidateMetadata_AllInvalid(t *testing.T) {
	metadata := map[string]string{
		"externalID": "",
		"env_id":     "invalid-uuid",
		"client_ip":  "invalid-ip",
		"sessionID":  "",
		"userAgent":  string(make([]byte, 1025)),
		"timestamp":  "invalid-timestamp",
	}

	result := ValidateMetadata(metadata)
	if !result.HasErrors() {
		t.Error("expected multiple errors")
	}

	if len(result.Errors) < 5 {
		t.Errorf("expected at least 5 errors, got %d", len(result.Errors))
	}
}