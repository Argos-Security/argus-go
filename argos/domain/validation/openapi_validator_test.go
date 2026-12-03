package validation

import (
	"net/http"
	"testing"
)

const testSpec = `{
  "openapi":"3.0.0",
  "info":{"title":"t","version":"1"},
  "paths":{
    "/api/todos":{
      "get":{"parameters":[
        {"name":"limit","in":"query","required":true,"schema":{"type":"integer"}}
      ],"responses":{"200":{"description":"ok"}}},
      "post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{
        "type":"object","required":["text"],"properties":{"text":{"type":"string"}}
      }}}},"responses":{"200":{"description":"ok"}}}
    },
    "/api/todos/{id}":{"get":{"parameters":[
      {"name":"id","in":"path","required":true,"schema":{"type":"integer"}}
    ],"responses":{"200":{"description":"ok"}}}}
  }
}`

func mustSpec(t *testing.T) *OpenApiSpec {
	t.Helper()
	s, err := ParseSpec([]byte(testSpec))
	if err != nil || s == nil {
		t.Fatalf("parse: %v", err)
	}
	return s
}

func TestOpenApiValidator_Valid(t *testing.T) {
	r, err := OpenApiValidator{}.Validate(mustSpec(t), "GET", "/api/todos",
		http.Header{}, map[string][]string{"limit": {"5"}}, nil)
	if err != nil || !r.Valid || !r.RouteMatched || r.MatchedPath != "/api/todos" {
		t.Fatalf("r=%+v err=%v", r, err)
	}
}

func TestOpenApiValidator_UnknownRoute(t *testing.T) {
	r, _ := OpenApiValidator{}.Validate(mustSpec(t), "GET", "/nope", nil, nil, nil)
	if r.Valid || r.RouteMatched || r.Violations[0].Type != "UNKNOWN_ROUTE" || r.Violations[0].Severity != 80 {
		t.Fatalf("r=%+v", r)
	}
}

func TestOpenApiValidator_MissingRequiredParam(t *testing.T) {
	r, _ := OpenApiValidator{}.Validate(mustSpec(t), "GET", "/api/todos", nil, nil, nil)
	if r.Valid {
		t.Fatalf("expected invalid, got %+v", r)
	}
	if r.Violations[0].Type != "MISSING_PARAM" || r.Violations[0].Severity != 60 {
		t.Fatalf("violations=%+v", r.Violations)
	}
}

func TestOpenApiValidator_InvalidBody(t *testing.T) {
	r, _ := OpenApiValidator{}.Validate(mustSpec(t), "POST", "/api/todos",
		http.Header{"Content-Type": {"application/json"}}, nil, []byte(`{"nope":1}`))
	if r.Valid {
		t.Fatalf("expected invalid, got %+v", r)
	}
	if r.Violations[0].Type != "INVALID_BODY" || r.Violations[0].Severity != 50 {
		t.Fatalf("violations=%+v", r.Violations)
	}
}

func TestOpenApiValidator_TypeMismatch(t *testing.T) {
	r, _ := OpenApiValidator{}.Validate(mustSpec(t), "GET", "/api/todos/abc", nil, nil, nil)
	if !r.Valid {
		t.Fatalf("TYPE_MISMATCH is advisory, got %+v", r)
	}
	if r.Violations[0].Type != "TYPE_MISMATCH" || r.Violations[0].Severity != 30 {
		t.Fatalf("violations=%+v", r.Violations)
	}
}
