package validation

import (
	"context"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
)

// OpenApiValidator is a pure validator: takes a parsed [[OpenApiSpec]] and
// a request, returns a [[SdkValidationResult]]. No I/O, no caching.
type OpenApiValidator struct{}

// Validate validates one request against the spec.
func (OpenApiValidator) Validate(
	spec *OpenApiSpec,
	method, path string,
	headers http.Header,
	query map[string][]string,
	body []byte,
) (*SdkValidationResult, error) {
	result := &SdkValidationResult{Valid: true}

	req, err := http.NewRequest(method, path, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	q := req.URL.Query()
	for k, vs := range query {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	req.URL.RawQuery = q.Encode()

	route, pathParams, err := spec.Router.FindRoute(req)
	if err != nil {
		result.Valid = false
		result.RouteMatched = false
		result.Violations = append(result.Violations, SdkValidationViolation{
			Type:     "UNKNOWN_ROUTE",
			Message:  "No route matched in spec",
			Severity: 80,
		})
		return result, nil
	}

	result.RouteMatched = true
	result.MatchedPath = route.Path

	input := &openapi3filter.RequestValidationInput{
		Request:    req,
		PathParams: pathParams,
		Route:      route,
	}

	if err := openapi3filter.ValidateRequest(context.Background(), input); err != nil {
		if reqErr, ok := err.(*openapi3filter.RequestError); ok {
			if schemaErr, ok := reqErr.Err.(*openapi3.SchemaError); ok {
				result.Violations = append(result.Violations, SdkValidationViolation{
					Type:     "INVALID_BODY",
					Field:    strings.Join(schemaErr.JSONPointer(), "."),
					Message:  schemaErr.Error(),
					Severity: 50,
				})
			} else if reqErr.Parameter != nil {
				typ, severity := "TYPE_MISMATCH", 30
				if strings.Contains(strings.ToLower(reqErr.Err.Error()), "required") {
					typ, severity = "MISSING_PARAM", 60
				}
				result.Violations = append(result.Violations, SdkValidationViolation{
					Type:     typ,
					Field:    reqErr.Parameter.Name,
					Message:  reqErr.Error(),
					Severity: severity,
				})
			} else {
				result.Violations = append(result.Violations, SdkValidationViolation{
					Type:     "INVALID_BODY",
					Message:  reqErr.Error(),
					Severity: 50,
				})
			}
		} else if secErr, ok := err.(*openapi3filter.SecurityRequirementsError); ok {
			result.Violations = append(result.Violations, SdkValidationViolation{
				Type:     "MISSING_PARAM",
				Message:  secErr.Error(),
				Severity: 60,
			})
		} else {
			result.Violations = append(result.Violations, SdkValidationViolation{
				Type:     "TYPE_MISMATCH",
				Message:  err.Error(),
				Severity: 30,
			})
		}
	}
	// Match the documented severity threshold: only violations >= 50 make the
	// event invalid; TYPE_MISMATCH (30) is advisory.
	for _, v := range result.Violations {
		if v.Severity >= 50 {
			result.Valid = false
		}
	}
	return result, nil
}
