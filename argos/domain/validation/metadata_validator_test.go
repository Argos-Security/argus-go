package validation

import "testing"

func TestValidateMetadata_Valid(t *testing.T) {
	r := ValidateMetadata(map[string]string{
		"externalID": "u1",
		"env_id":     "11111111-1111-1111-1111-111111111111",
		"client_ip":  "203.0.113.1",
		"timestamp":  "2026-01-02T03:04:05Z",
	})
	if r.HasErrors() {
		t.Fatalf("unexpected errors: %#v", r.Errors)
	}
}

func TestValidateMetadata_MissingExternalID(t *testing.T) {
	r := ValidateMetadata(map[string]string{})
	if !r.HasErrors() || r.Errors[0].Field != "externalid" {
		t.Fatalf("errors = %#v", r.Errors)
	}
}

func TestValidateMetadata_BadIPAndUUIDAndTime(t *testing.T) {
	r := ValidateMetadata(map[string]string{
		"externalID": "u",
		"client_ip":  "999.1.1.1",
		"env_id":     "nope",
		"timestamp":  "yesterday",
	})
	if r.Count() != 3 {
		t.Fatalf("expected 3 errors, got %#v", r.Errors)
	}
}

func TestValidateMetadata_IPv6(t *testing.T) {
	r := ValidateMetadata(map[string]string{"externalID": "u", "client_ip": "2001:db8::1"})
	if r.HasErrors() {
		t.Fatalf("unexpected errors: %#v", r.Errors)
	}
}
