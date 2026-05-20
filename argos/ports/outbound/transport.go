// Package outbound holds the outbound-port interfaces. Concrete
// implementations live under adapters/http.
package outbound

// TransportRequest is the I/O-agnostic envelope.
type TransportRequest struct {
	Method       string
	Endpoint     string
	Body         interface{}
	Query        map[string]string
	ExtraHeaders map[string]string
}

// TransportResponse is what the application layer gets back.
type TransportResponse struct {
	Status         int
	Body           []byte
	RetryAfterSecs float64
}

func (r *TransportResponse) IsSuccess() bool {
	return r.Status >= 200 && r.Status < 300
}

// Transport is the outbound port the application layer calls into.
type Transport interface {
	Send(req TransportRequest) (*TransportResponse, error)
}
