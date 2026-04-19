/*
Jidar Security SDK - Core Client

Production-ready Go client for Jidar security API.

Features:
- Retry with exponential backoff and jitter
- Circuit breaker pattern
- Event queue for offline resilience
- Connection pooling
*/
package argus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Default configuration values
const (
	DefaultBaseURL                 = "http://localhost:7656"
	DefaultTimeout                 = 30 * time.Second
	DefaultMaxRetries              = 3
	DefaultRetryBaseDelay          = 500 * time.Millisecond
	DefaultRetryMaxDelay           = 30 * time.Second
	DefaultCircuitBreakerThreshold = 5
	DefaultCircuitBreakerTimeout   = 60 * time.Second
	DefaultQueueSize               = 1000
)

// RetryStrategy defines how to calculate retry delays
type RetryStrategy string

const (
	RetryStrategyNone        RetryStrategy = "none"
	RetryStrategyLinear      RetryStrategy = "linear"
	RetryStrategyExponential RetryStrategy = "exponential"
)

// Config for the Jidar client
type Config struct {
	APIKey                  string
	BaseURL                 string
	Timeout                 time.Duration
	MaxRetries              int
	RetryStrategy           RetryStrategy
	RetryBaseDelay          time.Duration
	RetryMaxDelay           time.Duration
	RetryJitter             bool
	CircuitBreakerThreshold int
	CircuitBreakerTimeout   time.Duration
	QueueSize               int
	HTTPClient              *http.Client
	AutoBlockOnBlock        bool          // Automatically block IP when ingest returns BLOCK verdict
	AutoBlockTTL            time.Duration // TTL for auto-blocked IPs (default 1 hour)
}

// Option configures the client
type Option func(*Config)

// Ingest sends a single event to the Jidar API
func (c *Client) Ingest(payload map[string]interface{}, metadata map[string]string) (*Event, error) {
	data := map[string]interface{}{
		"payload": payload,
	}
	if metadata != nil {
		formattedMetadata := make(map[string]string)
		if v, ok := metadata["externalID"]; ok {
			formattedMetadata["externalID"] = v
		} else if v, ok := metadata["external_id"]; ok {
			formattedMetadata["externalID"] = v
		}
		if v, ok := metadata["sessionID"]; ok {
			formattedMetadata["sessionID"] = v
		} else if v, ok := metadata["session_id"]; ok {
			formattedMetadata["sessionID"] = v
		}
		if len(formattedMetadata) > 0 {
			data["metadata"] = formattedMetadata
		}
	}

	respBody, err := c.request("POST", "/api/v1/ingest", data)
	if err != nil {
		return nil, err
	}

	var response struct {
		EventID      string  `json:"event_id"`
		Verdict      string  `json:"verdict"`
		Reason       string  `json:"reason"`
		AnomalyScore float64 `json:"anomaly_score"`
	}
	if err := json.Unmarshal(respBody, &response); err != nil {
		return nil, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	event := &Event{
		ID:       response.EventID,
		EventID:  response.EventID,
		Signal:   response.Verdict,
		Payload:  payload,
		Decision: &Decision{Verdict: response.Verdict, Reason: response.Reason},
	}

	if response.AnomalyScore > 0 {
		event.Decision.Reason = fmt.Sprintf("anomaly_score=%.2f %s", response.AnomalyScore, response.Reason)
	}

	// Auto-block IP if verdict is BLOCK and auto-block is enabled
	if c.config.AutoBlockOnBlock && response.Verdict == "BLOCK" {
		if clientIP, ok := metadata["client_ip"]; ok && clientIP != "" {
			if envID, ok := metadata["env_id"]; ok && envID != "" {
				go func(ip, envID string) {
					if _, err := c.BlockIP(ip, envID, "auto_blocked: ML verdict"); err != nil {
						fmt.Printf("[Jidar] Auto-block failed for IP %s: %v\n", ip, err)
					} else {
						fmt.Printf("[Jidar] Auto-blocked IP %s after BLOCK verdict\n", ip)
					}
				}(clientIP, envID)
			}
		}
	}

	return event, nil
}

// Event represents an event sent to Jidar
type Event struct {
	ID             string                 `json:"ID"`
	EventID        string                 `json:"event_id"`
	SessionID      string                 `json:"SessionID"`
	EnvironmentID  string                 `json:"EnvironmentID"`
	Time           string                 `json:"Time"`
	Signal         string                 `json:"Signal"`
	Verdict        *Verdict               `json:"Verdict,omitempty"`
	Payload        map[string]interface{} `json:"Payload"`
	Session        *Session               `json:"Session,omitempty"`
	Environment    map[string]interface{} `json:"Environment,omitempty"`
	Decision       *Decision              `json:"Decision,omitempty"`
	Investigations []Investigation        `json:"Investigations,omitempty"`
}

// Verdict represents the verdict from the backend
type Verdict struct {
	ExecutiveSummary     string  `json:"ExecutiveSummary"`
	ThreatClassification string  `json:"ThreatClassification"`
	Severity             int     `json:"Severity"`
	RecommendedAction    string  `json:"RecommendedAction"`
	Model                string  `json:"Model"`
	Confidence           float64 `json:"Confidence"`
}

// Decision represents a decision/verdict from Jidar
type Decision struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

// Session represents a session
type Session struct {
	ID            string `json:"ID"`
	IdentityID    string `json:"Identity_id"`
	EnvironmentID string `json:"EnvironmentID"`
	StartedAt     string `json:"StartedAt"`
	EndedAt       string `json:"EndedAt,omitempty"`
	UserAgent     string `json:"UserAgent,omitempty"`
	IPAddress     string `json:"IPAddress,omitempty"`
}

// Investigation represents an investigation
type Investigation struct {
	ID        string                 `json:"id"`
	EventID   string                 `json:"event_id"`
	Status    string                 `json:"status"`
	CreatedAt string                 `json:"created_at"`
	Findings  map[string]interface{} `json:"findings,omitempty"`
}

// JidarError is the base error type
type JidarError struct {
	Message string
}

func (e *JidarError) Error() string {
	return e.Message
}

// JidarAPIError represents API errors
type JidarAPIError struct {
	Message    string
	StatusCode int
	Response   string
}

func (e *JidarAPIError) Error() string {
	return fmt.Sprintf("%s (status: %d)", e.Message, e.StatusCode)
}

// JidarAuthenticationError represents auth errors
type JidarAuthenticationError struct {
	*JidarAPIError
}

// JidarRateLimitError represents rate limit errors
type JidarRateLimitError struct {
	*JidarAPIError
	RetryAfter float64
}

// JidarTimeoutError represents timeout errors
type JidarTimeoutError struct {
	Message string
}

func (e *JidarTimeoutError) Error() string {
	return e.Message
}

// JidarCircuitOpenError represents circuit breaker open state
type JidarCircuitOpenError struct {
	Message string
}

func (e *JidarCircuitOpenError) Error() string {
	return e.Message
}

// Client is the main Jidar client
type Client struct {
	config          *Config
	httpClient      *http.Client
	failureCount    int
	lastFailureTime time.Time
	circuitOpen     bool
	mu              sync.RWMutex
	eventQueue      []queueItem
	queueMu         sync.Mutex
}

type queueItem struct {
	Payload  map[string]interface{}
	Metadata map[string]string
}

// NewClient creates a new Jidar client
func NewClient(apiKey string, opts ...Option) (*Client, error) {
	if apiKey == "" {
		return nil, errors.New("api key is required")
	}

	cfg := &Config{
		APIKey:                  apiKey,
		BaseURL:                 DefaultBaseURL,
		Timeout:                 DefaultTimeout,
		MaxRetries:              DefaultMaxRetries,
		RetryStrategy:           RetryStrategyExponential,
		RetryBaseDelay:          DefaultRetryBaseDelay,
		RetryMaxDelay:           DefaultRetryMaxDelay,
		RetryJitter:             true,
		CircuitBreakerThreshold: DefaultCircuitBreakerThreshold,
		CircuitBreakerTimeout:   DefaultCircuitBreakerTimeout,
		QueueSize:               DefaultQueueSize,
		AutoBlockOnBlock:        false,
		AutoBlockTTL:            1 * time.Hour,
	}

	for _, opt := range opts {
		opt(cfg)
	}

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: cfg.Timeout,
		}
	}

	return &Client{
		config:     cfg,
		httpClient: cfg.HTTPClient,
	}, nil
}

// WithBaseURL sets the base URL
func WithBaseURL(url string) Option {
	return func(c *Config) {
		c.BaseURL = url
	}
}

// WithTimeout sets the timeout
func WithTimeout(timeout time.Duration) Option {
	return func(c *Config) {
		c.Timeout = timeout
	}
}

// WithMaxRetries sets max retries
func WithMaxRetries(n int) Option {
	return func(c *Config) {
		c.MaxRetries = n
	}
}

// WithRetryStrategy sets the retry strategy
func WithRetryStrategy(strategy RetryStrategy) Option {
	return func(c *Config) {
		c.RetryStrategy = strategy
	}
}

// WithHTTPClient sets a custom HTTP client
func WithHTTPClient(client *http.Client) Option {
	return func(c *Config) {
		c.HTTPClient = client
	}
}

// WithAutoBlock enables auto-blocking IP when ingest returns BLOCK verdict
func WithAutoBlock(enabled bool, ttl ...time.Duration) Option {
	return func(c *Config) {
		c.AutoBlockOnBlock = enabled
		if len(ttl) > 0 {
			c.AutoBlockTTL = ttl[0]
		}
	}
}

func (c *Client) isCircuitOpen() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.circuitOpen {
		return false
	}

	elapsed := time.Since(c.lastFailureTime)
	if elapsed > c.config.CircuitBreakerTimeout {
		return false
	}

	return true
}

func (c *Client) recordFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.failureCount++
	c.lastFailureTime = time.Now()

	if c.failureCount >= c.config.CircuitBreakerThreshold {
		c.circuitOpen = true
		fmt.Printf("[Jidar] Circuit breaker opened after %d failures\n", c.failureCount)
	}
}

func (c *Client) recordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.failureCount = 0
	c.circuitOpen = false
}

func (c *Client) calculateDelay(attempt int) time.Duration {
	var delay time.Duration

	switch c.config.RetryStrategy {
	case RetryStrategyLinear:
		delay = c.config.RetryBaseDelay * time.Duration(attempt)
	case RetryStrategyExponential:
		delay = c.config.RetryBaseDelay * time.Duration(math.Pow(2, float64(attempt-1)))
	default:
		delay = c.config.RetryBaseDelay
	}

	delay = min(delay, c.config.RetryMaxDelay)

	if c.config.RetryJitter {
		jitter := 0.5 + rand.Float64()*0.5
		delay = time.Duration(float64(delay) * jitter)
	}

	return delay
}

func (c *Client) request(method, endpoint string, body interface{}) ([]byte, error) {
	if c.isCircuitOpen() {
		return nil, &JidarCircuitOpenError{Message: "Circuit breaker is open. Too many recent failures."}
	}

	var requestBody io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		requestBody = bytes.NewReader(jsonBody)
	}

	url := c.config.BaseURL + endpoint
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		req, err := http.NewRequest(method, url, requestBody)
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", c.config.APIKey)
		req.Header.Set("User-Agent", "Jidar-Go-SDK/1.0.0")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request failed: %w", err)

			var timeoutErr *net.OpError
			if errors.As(err, &timeoutErr) {
				lastErr = &JidarTimeoutError{Message: err.Error()}
			}

			if attempt < c.config.MaxRetries {
				delay := c.calculateDelay(attempt + 1)
				fmt.Printf("[Jidar] Request failed, retrying in %v\n", delay)
				time.Sleep(delay)
				continue
			}
			c.recordFailure()
			return nil, lastErr
		}
		defer resp.Body.Close()

		c.recordSuccess()

		respBody, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("failed to read response: %w", readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return respBody, nil
		}

		if resp.StatusCode == 401 {
			return nil, &JidarAuthenticationError{
				JidarAPIError: &JidarAPIError{
					Message:    "Invalid API key",
					StatusCode: resp.StatusCode,
					Response:   string(respBody),
				},
			}
		}

		// 403 can be a valid security response (BLOCK verdict) not an error
		if resp.StatusCode == 403 {
			// Check if it's a valid event response (has event_id) or an actual error
			var respMap map[string]interface{}
			if json.Unmarshal(respBody, &respMap) == nil {
				if _, hasEventID := respMap["event_id"]; hasEventID {
					// It's a valid security response with event data
					return respBody, nil
				}
			}
			// Otherwise it's an actual error
			return nil, &JidarAPIError{
				Message:    fmt.Sprintf("API error: %d", resp.StatusCode),
				StatusCode: resp.StatusCode,
				Response:   string(respBody),
			}
		}

		if resp.StatusCode == 429 {
			retryAfter := 60.0
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if parsed, err := strconv.ParseFloat(ra, 64); err == nil {
					retryAfter = parsed
				}
			}
			return nil, &JidarRateLimitError{
				JidarAPIError: &JidarAPIError{
					Message:    "Rate limit exceeded",
					StatusCode: resp.StatusCode,
					Response:   string(respBody),
				},
				RetryAfter: retryAfter,
			}
		}

		if resp.StatusCode >= 500 {
			lastErr = &JidarAPIError{
				Message:    fmt.Sprintf("Server error: %d", resp.StatusCode),
				StatusCode: resp.StatusCode,
				Response:   string(respBody),
			}
			if attempt < c.config.MaxRetries {
				delay := c.calculateDelay(attempt + 1)
				fmt.Printf("[Jidar] Server error, retrying in %v\n", delay)
				time.Sleep(delay)
				continue
			}
			c.recordFailure()
			return nil, lastErr
		}

		return nil, &JidarAPIError{
			Message:    fmt.Sprintf("API error: %d", resp.StatusCode),
			StatusCode: resp.StatusCode,
			Response:   string(respBody),
		}
	}

	return nil, lastErr
}

// IngestBatch sends multiple events in a single request
func (c *Client) IngestBatch(payloads []map[string]interface{}, metadata []map[string]string) ([]Event, error) {
	data := map[string]interface{}{
		"payloads": payloads,
	}
	if metadata != nil {
		data["metadata"] = metadata
	}

	respBody, err := c.request("POST", "/api/v1/ingest/batch", data)
	if err != nil {
		return nil, err
	}

	var responses []struct {
		EventID      string  `json:"event_id"`
		Verdict      string  `json:"verdict"`
		Reason       string  `json:"reason"`
		AnomalyScore float64 `json:"anomaly_score"`
	}
	if err := json.Unmarshal(respBody, &responses); err != nil {
		return nil, fmt.Errorf("failed to unmarshal events: %w", err)
	}

	events := make([]Event, len(responses))
	for i, r := range responses {
		events[i] = Event{
			ID:       r.EventID,
			EventID:  r.EventID,
			Signal:   r.Verdict,
			Decision: &Decision{Verdict: r.Verdict, Reason: r.Reason},
		}
	}

	return events, nil
}

// GetDecision gets the decision for an event
func (c *Client) GetDecision(eventID string) (*Decision, error) {
	respBody, err := c.request("GET", fmt.Sprintf("/api/v1/events/%s/decision", eventID), nil)
	if err != nil {
		return nil, err
	}

	var decision Decision
	if err := json.Unmarshal(respBody, &decision); err != nil {
		return nil, fmt.Errorf("failed to unmarshal decision: %w", err)
	}

	return &decision, nil
}

// QueueEvent queues an event for later processing
func (c *Client) QueueEvent(payload map[string]interface{}, metadata map[string]string) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()

	if len(c.eventQueue) >= c.config.QueueSize {
		fmt.Println("[Jidar] Event queue full, dropping oldest event")
		c.eventQueue = c.eventQueue[1:]
	}

	c.eventQueue = append(c.eventQueue, queueItem{
		Payload:  payload,
		Metadata: metadata,
	})
}

// FlushQueue sends all queued events to the API
func (c *Client) FlushQueue() ([]Event, error) {
	c.queueMu.Lock()
	if len(c.eventQueue) == 0 {
		c.queueMu.Unlock()
		return nil, nil
	}

	events := make([]queueItem, len(c.eventQueue))
	copy(events, c.eventQueue)
	c.eventQueue = nil
	c.queueMu.Unlock()

	payloads := make([]map[string]interface{}, len(events))
	metadata := make([]map[string]string, 0, len(events))

	for i, e := range events {
		payloads[i] = e.Payload
		if e.Metadata != nil {
			metadata = append(metadata, e.Metadata)
		}
	}

	if len(metadata) > 0 {
		return c.IngestBatch(payloads, metadata)
	}
	return c.IngestBatch(payloads, nil)
}

// HealthCheck checks the health of the Jidar API
func (c *Client) HealthCheck() (map[string]interface{}, error) {
	respBody, err := c.request("GET", "/health", nil)
	if err != nil {
		return nil, err
	}

	var health map[string]interface{}
	if err := json.Unmarshal(respBody, &health); err != nil {
		return nil, fmt.Errorf("failed to unmarshal health: %w", err)
	}

	return health, nil
}

// IsBlocked checks if an IP is blocked in Jidar
func (c *Client) IsBlocked(ip string) (bool, string, error) {
	respBody, err := c.request("GET", "/api/v1/admin/blocklist/ip/check?ip="+ip, nil)
	if err != nil {
		return false, "", err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return false, "", fmt.Errorf("failed to unmarshal response: %w", err)
	}

	blocked, ok := result["blocked"].(bool)
	if !ok {
		return false, "", fmt.Errorf("invalid response: missing 'blocked' field")
	}

	reason := ""
	if r, ok := result["reason"].(string); ok {
		reason = r
	}

	return blocked, reason, nil
}

// IsUserBlocked checks if a user_id is blocked in Jidar
func (c *Client) IsUserBlocked(userID string) (bool, string, error) {
	respBody, err := c.request("GET", "/api/v1/admin/blocklist/user/check?user_id="+userID, nil)
	if err != nil {
		return false, "", err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return false, "", fmt.Errorf("failed to unmarshal response: %w", err)
	}

	blocked, ok := result["blocked"].(bool)
	if !ok {
		return false, "", fmt.Errorf("invalid response: missing 'blocked' field")
	}

	reason := ""
	if r, ok := result["reason"].(string); ok {
		reason = r
	}

	return blocked, reason, nil
}

// BlocklistEntry represents an entry in the blocklist
type BlocklistEntry struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	Value         string `json:"value"`
	Reason        string `json:"reason"`
	BlockedAt     string `json:"blocked_at"`
	ExpiresAt     string `json:"expires_at"`
	EnvironmentID string `json:"environment_id"`
}

// GetBlocklist returns all blocked entries
func (c *Client) GetBlocklist() ([]BlocklistEntry, error) {
	respBody, err := c.request("GET", "/api/v1/admin/blocklist", nil)
	if err != nil {
		return nil, err
	}

	var entries []BlocklistEntry
	if err := json.Unmarshal(respBody, &entries); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist: %w", err)
	}

	return entries, nil
}

// BlockIP adds an IP to the blocklist
func (c *Client) BlockIP(ip, environmentID, reason string) (*BlocklistEntry, error) {
	data := map[string]interface{}{
		"type":           "ip",
		"value":          ip,
		"environment_id": environmentID,
	}
	if reason != "" {
		data["reason"] = reason
	}

	respBody, err := c.request("POST", "/api/v1/admin/blocklist", data)
	if err != nil {
		return nil, err
	}

	var entry BlocklistEntry
	if err := json.Unmarshal(respBody, &entry); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist entry: %w", err)
	}

	return &entry, nil
}

// BlockUser adds a user to the blocklist
func (c *Client) BlockUser(userID, environmentID, reason string) (*BlocklistEntry, error) {
	data := map[string]interface{}{
		"type":           "user",
		"value":          userID,
		"environment_id": environmentID,
	}
	if reason != "" {
		data["reason"] = reason
	}

	respBody, err := c.request("POST", "/api/v1/admin/blocklist", data)
	if err != nil {
		return nil, err
	}

	var entry BlocklistEntry
	if err := json.Unmarshal(respBody, &entry); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist entry: %w", err)
	}

	return &entry, nil
}

// Unblock removes an entry from the blocklist
func (c *Client) Unblock(entryID string) error {
	_, err := c.request("DELETE", "/api/v1/admin/blocklist/"+entryID, nil)
	return err
}

// BlockStatus represents the result of an access check
type BlockStatus struct {
	IPBlocked   bool
	IPReason    string
	UserBlocked bool
	UserReason  string
	Blocked     bool // true if either IP or user is blocked
	BlockReason string
}

// CheckAccess checks if an IP or user_id is blocked
// Returns a BlockStatus with details about any blocks
func (c *Client) CheckAccess(ip, userID string) (*BlockStatus, error) {
	status := &BlockStatus{
		Blocked: false,
	}

	// Check IP if provided
	if ip != "" {
		ipBlocked, ipReason, err := c.IsBlocked(ip)
		if err != nil {
			return nil, fmt.Errorf("failed to check IP block status: %w", err)
		}
		status.IPBlocked = ipBlocked
		status.IPReason = ipReason
		if ipBlocked {
			status.Blocked = true
			status.BlockReason = ipReason
		}
	}

	// Check user_id if provided
	if userID != "" {
		userBlocked, userReason, err := c.IsUserBlocked(userID)
		if err != nil {
			return nil, fmt.Errorf("failed to check user block status: %w", err)
		}
		status.UserBlocked = userBlocked
		status.UserReason = userReason
		if userBlocked {
			status.Blocked = true
			if status.BlockReason == "" {
				status.BlockReason = userReason
			} else {
				status.BlockReason = status.BlockReason + "; " + userReason
			}
		}
	}

	return status, nil
}

// Close closes the client and releases resources
func (c *Client) Close() error {
	c.queueMu.Lock()
	c.eventQueue = nil
	c.queueMu.Unlock()
	return nil
}
