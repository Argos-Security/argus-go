/*
argos Core - Transport

Package core provides HTTP transport for the argos SDK.
*/
package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// TransportConfig configures the HTTP transport
type TransportConfig struct {
	BaseURL  string         // Base URL for the API
	Timeout  time.Duration  // Request timeout
	Headers http.Header    // Default headers
}

// TransportError represents transport errors
type TransportError struct {
	Message    string
	StatusCode int
	Response   string
}

func (e *TransportError) Error() string {
	return fmt.Sprintf("%s (status: %d)", e.Message, e.StatusCode)
}

// HTTPTransport handles HTTP requests
type HTTPTransport struct {
	config    TransportConfig
	httpClient *http.Client
}

// NewHTTPTransport creates a new HTTP transport
func NewHTTPTransport(config TransportConfig) *HTTPTransport {
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}
	if config.Headers == nil {
		config.Headers = make(http.Header)
	}

	return &HTTPTransport{
		config: config,
		httpClient: &http.Client{
			Timeout: config.Timeout,
		},
	}
}

// Request makes an HTTP request
func (t *HTTPTransport) Request(method, endpoint string, body interface{}, params map[string]string) (*http.Response, error) {
	u, err := url.Parse(t.config.BaseURL + endpoint)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}

	if params != nil {
		query := u.Query()
		for k, v := range params {
			query.Add(k, v)
		}
		u.RawQuery = query.Encode()
	}

	var requestBody io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		requestBody = bytes.NewReader(jsonBody)
	}

	req, err := http.NewRequest(method, u.String(), requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	for k, v := range t.config.Headers {
		req.Header[k] = v
	}

	return t.httpClient.Do(req)
}

// Get makes a GET request
func (t *HTTPTransport) Get(endpoint string, params map[string]string) (*http.Response, error) {
	return t.Request("GET", endpoint, nil, params)
}

// Post makes a POST request
func (t *HTTPTransport) Post(endpoint string, body interface{}) (*http.Response, error) {
	return t.Request("POST", endpoint, body, nil)
}

// Delete makes a DELETE request
func (t *HTTPTransport) Delete(endpoint string) (*http.Response, error) {
	return t.Request("DELETE", endpoint, nil, nil)
}