/*
argos Security SDK - Core Client

Production-ready Go client for argos security API.

Features:
- Retry with exponential backoff and jitter
- Circuit breaker pattern
- Event queue for offline resilience
- Connection pooling
*/
package argos

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"gitlab.com/argossecops/argos-go/argos/core"
	"gitlab.com/argossecops/argos-go/argos/models"
	"gitlab.com/argossecops/argos-go/argos/utils"
)

// Default configuration values
const (
	DefaultBaseURL                 = "https://api.argossecops.com"
	DefaultTimeout                 = 30 * time.Second
	DefaultMaxRetries              = 3
	DefaultRetryBaseDelay          = 500 * time.Millisecond
	DefaultRetryMaxDelay           = 30 * time.Second
	DefaultCircuitBreakerThreshold = 5
	DefaultCircuitBreakerTimeout   = 60 * time.Second
	DefaultQueueSize               = 1000
)

// RetryStrategy defines how to calculate retry delays
type RetryStrategy core.RetryStrategy

const (
	RetryStrategyNone        RetryStrategy = RetryStrategy(core.RetryStrategyNone)
	RetryStrategyLinear      RetryStrategy = RetryStrategy(core.RetryStrategyLinear)
	RetryStrategyExponential RetryStrategy = RetryStrategy(core.RetryStrategyExponential)
)

// Config for the argos client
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
	TrustedProxies          []string     // Trusted proxy CIDR ranges
	EnvironmentID           string        // Organization's environment ID
	FlushInterval           time.Duration // Interval for auto-flushing queued events
}

// Option configures the client
type Option func(*Config)

// Client is the main argos client
type Client struct {
	config          *Config
	httpClient      *http.Client
	circuitBreaker *core.CircuitBreaker
	retryCalculator *core.RetryCalculator
	mu             sync.RWMutex
	eventQueue     []queueItem
	queueMu        sync.Mutex
	stopChan       chan struct{}
	flushInterval  time.Duration
}

type queueItem struct {
	Payload  map[string]interface{}
	Metadata map[string]string
}

// NewClient creates a new argos client
func NewClient(apiKey string, opts ...Option) (*Client, error) {
	if apiKey == "" {
		return nil, errors.New("api key is required")
	}

	cfg := &Config{
		APIKey:                  apiKey,
		BaseURL:                 DefaultBaseURL,
		Timeout:                DefaultTimeout,
		MaxRetries:             DefaultMaxRetries,
		RetryStrategy:          RetryStrategyExponential,
		RetryBaseDelay:         DefaultRetryBaseDelay,
		RetryMaxDelay:          DefaultRetryMaxDelay,
		RetryJitter:            true,
		CircuitBreakerThreshold: DefaultCircuitBreakerThreshold,
		CircuitBreakerTimeout:  DefaultCircuitBreakerTimeout,
		QueueSize:              DefaultQueueSize,
		AutoBlockOnBlock:       false,
		AutoBlockTTL:           1 * time.Hour,
	}

	for _, opt := range opts {
		opt(cfg)
	}

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: cfg.Timeout,
		}
	}

	circuitBreaker := core.NewCircuitBreaker(core.CircuitBreakerConfig{
		Threshold: cfg.CircuitBreakerThreshold,
		Timeout:  cfg.CircuitBreakerTimeout,
	})

	retryCalculator := core.NewRetryCalculator(core.RetryConfig{
		Strategy:   core.RetryStrategy(cfg.RetryStrategy),
		BaseDelay:  cfg.RetryBaseDelay,
		MaxDelay:  cfg.RetryMaxDelay,
		Jitter:    cfg.RetryJitter,
		MaxRetries: cfg.MaxRetries,
	})

	client := &Client{
		config:          cfg,
		httpClient:      cfg.HTTPClient,
		circuitBreaker:  circuitBreaker,
		retryCalculator: retryCalculator,
		stopChan:        make(chan struct{}),
		flushInterval:   cfg.FlushInterval,
	}

	if client.flushInterval > 0 {
		go client.backgroundWorker()
	}

	return client, nil
}

func (c *Client) backgroundWorker() {
	ticker := time.NewTicker(c.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.FlushQueue()
		case <-c.stopChan:
			return
		}
	}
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

// WithTrustedProxies sets trusted proxy CIDR ranges
func WithTrustedProxies(proxies []string) Option {
	return func(c *Config) {
		c.TrustedProxies = proxies
	}
}

// WithEnvironmentID sets the environment ID
func WithEnvironmentID(id string) Option {
	return func(c *Config) {
		c.EnvironmentID = id
	}
}

// WithFlushInterval sets the flush interval for background processing
func WithFlushInterval(d time.Duration) Option {
	return func(c *Config) {
		c.FlushInterval = d
	}
}

// Initialize performs client initialization, including environment ID auto-detection
func (c *Client) Initialize() error {
	if c.config.EnvironmentID != "" {
		return nil
	}

	respBody, err := c.request("GET", "/api/v1/me", nil)
	if err != nil {
		fmt.Printf("[argos] Environment auto-detection failed: %v\n", err)
		return nil // Don't fail initialization if auto-detection fails
	}

	var data struct {
		EnvironmentID string `json:"environment_id"`
	}
	if err := json.Unmarshal(respBody, &data); err == nil && data.EnvironmentID != "" {
		c.mu.Lock()
		c.config.EnvironmentID = data.EnvironmentID
		c.mu.Unlock()
		fmt.Printf("[argos] Auto-detected environment ID: %s\n", data.EnvironmentID)
	}

	return nil
}

func (c *Client) getHeaders() map[string]string {
	return map[string]string{
		"Content-Type": "application/json",
		"X-API-Key":   c.config.APIKey,
		"User-Agent":   "argos-Go-SDK/1.0.0",
	}
}

func (c *Client) sleep(d time.Duration) {
	time.Sleep(d)
}

func (c *Client) request(method, endpoint string, body interface{}) ([]byte, error) {
	if c.circuitBreaker.IsOpen() {
		return nil, utils.NewArgosCircuitOpenError("Circuit breaker is open. Too many recent failures.")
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

		for k, v := range c.getHeaders() {
			req.Header.Set(k, v)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request failed: %w", err)

			var timeoutErr *net.OpError
			if errors.As(err, &timeoutErr) {
				lastErr = utils.NewArgosTimeoutError(err.Error())
			}

			if attempt < c.config.MaxRetries {
				delay := c.retryCalculator.CalculateDelay(attempt + 1)
				fmt.Printf("[argos] Request failed, retrying in %v\n", delay)
				c.sleep(delay)
				continue
			}
			c.circuitBreaker.RecordFailure()
			return nil, lastErr
		}
		defer resp.Body.Close()

		c.circuitBreaker.RecordSuccess()

		respBody, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("failed to read response: %w", readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return respBody, nil
		}

		if resp.StatusCode == 401 {
			return nil, utils.NewArgosAuthenticationError("Invalid API key", resp.StatusCode, string(respBody))
		}

		// 403 can be a valid security response (BLOCK verdict) not an error
		if resp.StatusCode == 403 {
			var respMap map[string]interface{}
			if json.Unmarshal(respBody, &respMap) == nil {
				if _, hasEventID := respMap["event_id"]; hasEventID {
					return respBody, nil
				}
			}
			return nil, &utils.ArgosAPIError{
				Message:    fmt.Sprintf("API error: %d", resp.StatusCode),
				StatusCode: resp.StatusCode,
				Response: string(respBody),
			}
		}

		if resp.StatusCode == 429 {
			retryAfter := 60.0
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if parsed, err := strconv.ParseFloat(ra, 64); err == nil {
					retryAfter = parsed
				}
			}
			return nil, utils.NewArgosRateLimitError("Rate limit exceeded", resp.StatusCode, string(respBody), retryAfter)
		}

		if resp.StatusCode >= 500 {
			lastErr = &utils.ArgosAPIError{
				Message:    fmt.Sprintf("Server error: %d", resp.StatusCode),
				StatusCode: resp.StatusCode,
				Response:  string(respBody),
			}
			if attempt < c.config.MaxRetries {
				delay := c.retryCalculator.CalculateDelay(attempt + 1)
				fmt.Printf("[argos] Server error, retrying in %v\n", delay)
				c.sleep(delay)
				continue
			}
			c.circuitBreaker.RecordFailure()
			return nil, lastErr
		}

		return nil, &utils.ArgosAPIError{
			Message:    fmt.Sprintf("API error: %d", resp.StatusCode),
			StatusCode: resp.StatusCode,
			Response:  string(respBody),
		}
	}

	return nil, lastErr
}

// Ingest sends a single event to the argos API
func (c *Client) Ingest(payload map[string]interface{}, metadata map[string]string) (*models.Event, error) {
	fmt.Printf("[argos] Ingest: sending event type=%v, path=%v, user_id=%v, ip=%v\n",
		payload["event_type"], payload["path"], payload["user_id"], payload["ip_address"])

	c.mu.RLock()
	envID := c.config.EnvironmentID
	c.mu.RUnlock()

	normalizedMetadata := c.normalizeMetadata(payload, metadata)
	
	data := map[string]interface{}{
		"payload": payload,
	}
	if len(normalizedMetadata) > 0 {
		data["metadata"] = normalizedMetadata
	}
	if envID != "" {
		data["environment_id"] = envID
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

	fmt.Printf("[argos] Ingest response: event_id=%s, verdict=%s, reason=%s\n",
		response.EventID, response.Verdict, response.Reason)

	event := &models.Event{
		ID:       response.EventID,
		EventID:  response.EventID,
		Signal:   response.Verdict,
		Payload:  payload,
		Decision: &models.Decision{Verdict: response.Verdict, Reason: response.Reason},
	}

	if response.AnomalyScore > 0 {
		event.Decision.Reason = fmt.Sprintf("anomaly_score=%.2f %s", response.AnomalyScore, response.Reason)
	}

	// Auto-block IP if verdict is BLOCK and auto-block is enabled
	if c.config.AutoBlockOnBlock && response.Verdict == "BLOCK" {
		if clientIP, ok := normalizedMetadata["client_ip"]; ok && clientIP != "" {
			if envID == "" {
				envID, _ = normalizedMetadata["env_id"]
			}
			if envID != "" {
				go func(ip, envID string) {
					if _, err := c.BlockIP(ip, envID, "auto_blocked: ML verdict"); err != nil {
						fmt.Printf("[argos] Auto-block failed for IP %s: %v\n", ip, err)
					} else {
						fmt.Printf("[argos] Auto-blocked IP %s after BLOCK verdict\n", ip)
					}
				}(clientIP, envID)
			}
		}
	}

	return event, nil
}

func (c *Client) normalizeMetadata(payload map[string]interface{}, metadata map[string]string) map[string]string {
	m := make(map[string]string)
	if metadata != nil {
		for k, v := range metadata {
			m[k] = v
		}
	}

	// Normalize IP
	if m["client_ip"] == "" && m["ipAddress"] != "" {
		m["client_ip"] = m["ipAddress"]
	}
	if m["client_ip"] == "" && payload["ip_address"] != nil {
		if ip, ok := payload["ip_address"].(string); ok {
			m["client_ip"] = ip
		}
	}

	// Normalize environment ID
	c.mu.RLock()
	if m["env_id"] == "" && c.config.EnvironmentID != "" {
		m["env_id"] = c.config.EnvironmentID
	}
	c.mu.RUnlock()

	// Normalize external ID
	if m["externalID"] == "" && m["external_id"] == "" {
		if userID, ok := payload["user_id"].(string); ok && userID != "" {
			m["externalID"] = userID
		} else {
			m["externalID"] = "anonymous"
		}
	}

	return m
}

// IngestBatch sends multiple events in a single request
func (c *Client) IngestBatch(payloads []map[string]interface{}, metadata []map[string]string) ([]models.Event, error) {
	c.mu.RLock()
	envID := c.config.EnvironmentID
	c.mu.RUnlock()

	formattedMetadata := make([]map[string]string, len(payloads))
	for i := range payloads {
		var m map[string]string
		if metadata != nil && i < len(metadata) {
			m = metadata[i]
		}
		formattedMetadata[i] = c.normalizeMetadata(payloads[i], m)
	}

	data := map[string]interface{}{
		"payloads": payloads,
		"metadata": formattedMetadata,
	}
	if envID != "" {
		data["environment_id"] = envID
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

	events := make([]models.Event, len(responses))
	for i, r := range responses {
		events[i] = models.Event{
			ID:       r.EventID,
			EventID:  r.EventID,
			Signal:   r.Verdict,
			Decision: &models.Decision{Verdict: r.Verdict, Reason: r.Reason},
		}

		// Auto-block for batch items
		if c.config.AutoBlockOnBlock && r.Verdict == "BLOCK" {
			m := formattedMetadata[i]
			if clientIP, ok := m["client_ip"]; ok && clientIP != "" {
				eID := envID
				if eID == "" {
					eID, _ = m["env_id"]
				}
				if eID != "" {
					go c.BlockIP(clientIP, eID, "auto_blocked: ML batch verdict")
				}
			}
		}
	}

	return events, nil
}

// GetDecision gets the decision for an event
func (c *Client) GetDecision(eventID string) (*models.Decision, error) {
	respBody, err := c.request("GET", fmt.Sprintf("/api/v1/events/%s/decision", eventID), nil)
	if err != nil {
		return nil, err
	}

	var decision models.Decision
	if err := json.Unmarshal(respBody, &decision); err != nil {
		return nil, fmt.Errorf("failed to unmarshal decision: %w", err)
	}

	return &decision, nil
}

// QueueEvent queues an event for later processing
func (c *Client) QueueEvent(payload map[string]interface{}, metadata map[string]string) {
	fmt.Printf("[argos] QueueEvent: queuing event type=%v, path=%v, user_id=%v, ip=%v (queue size: %d)\n",
		payload["event_type"], payload["path"], payload["user_id"], payload["ip_address"], len(c.eventQueue)+1)

	c.queueMu.Lock()
	defer c.queueMu.Unlock()

	if len(c.eventQueue) >= c.config.QueueSize {
		fmt.Println("[argos] Event queue full, dropping oldest event")
		c.eventQueue = c.eventQueue[1:]
	}

	c.eventQueue = append(c.eventQueue, queueItem{
		Payload:  payload,
		Metadata: metadata,
	})

	if c.flushInterval == 0 && len(c.eventQueue) >= 10 {
		fmt.Println("[argos] Queue auto-flushing (10 events reached, no flush interval set)")
		go c.FlushQueue()
	}
}

// FlushQueue sends all queued events to the API
func (c *Client) FlushQueue() ([]models.Event, error) {
	c.queueMu.Lock()
	if len(c.eventQueue) == 0 {
		c.queueMu.Unlock()
		return nil, nil
	}

	events := make([]queueItem, len(c.eventQueue))
	copy(events, c.eventQueue)
	c.eventQueue = nil
	c.queueMu.Unlock()

	fmt.Printf("[argos] FlushQueue: flushing %d events\n", len(events))

	payloads := make([]map[string]interface{}, len(events))
	metadata := make([]map[string]string, len(events))

	for i, e := range events {
		payloads[i] = e.Payload
		metadata[i] = e.Metadata
	}

	return c.IngestBatch(payloads, metadata)
}

// HealthCheck checks the health of the argos API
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

// IsBlocked checks if an IP is blocked in argos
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

// IsUserBlocked checks if a user_id is blocked in argos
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

// GetBlocklist returns all blocked entries
func (c *Client) GetBlocklist() ([]models.BlocklistEntry, error) {
	respBody, err := c.request("GET", "/api/v1/admin/blocklist", nil)
	if err != nil {
		return nil, err
	}

	var entries []models.BlocklistEntry
	if err := json.Unmarshal(respBody, &entries); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist: %w", err)
	}

	return entries, nil
}

// BlockIP adds an IP to the blocklist
func (c *Client) BlockIP(ip, environmentID, reason string) (*models.BlocklistEntry, error) {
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

	var entry models.BlocklistEntry
	if err := json.Unmarshal(respBody, &entry); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist entry: %w", err)
	}

	return &entry, nil
}

// BlockUser adds a user to the blocklist
func (c *Client) BlockUser(userID, environmentID, reason string) (*models.BlocklistEntry, error) {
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

	var entry models.BlocklistEntry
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

// Proxy proxies a request through argos
func (c *Client) Proxy(method, url string, headers map[string]string, body interface{}) (map[string]interface{}, error) {
	data := map[string]interface{}{
		"method":  method,
		"url":     url,
		"headers": headers,
		"body":    body,
	}

	respBody, err := c.request("POST", "/api/v1/proxy", data)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal proxy response: %w", err)
	}

	return result, nil
}

// CheckAccess checks if an IP or user_id is blocked
func (c *Client) CheckAccess(ip, userID string) (*models.BlockStatus, error) {
	status := &models.BlockStatus{
		Blocked: false,
	}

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
	close(c.stopChan)
	_, _ = c.FlushQueue()
	return nil
}

// Backwards compatibility - legacy calculateDelay
func (c *Client) calculateDelay(attempt int) time.Duration {
	return c.retryCalculator.CalculateDelay(attempt)
}
