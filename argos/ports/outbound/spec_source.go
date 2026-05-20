package outbound

// SpecSource is the outbound port for fetching the OpenAPI document.
// Implementations should return (nil, nil) when the document is
// unavailable; callers treat that as "validator inactive".
type SpecSource interface {
	Fetch() ([]byte, error)
}
