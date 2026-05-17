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
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"gitlab.com/argossecops/argos-go/argos/core"
	"gitlab.com/argossecops/argos-go/argos/models"
	"gitlab.com/argossecops/argos-go/argos/utils"
	"gitlab.com/argossecops/argos-go/argos/validation"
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
	DefaultFlushInterval           = 5 * time.Second
	DefaultBlockCacheTTL           = 60 * time.Second
)

type cacheEntry struct {
	blocked   bool
	reason    string
	expiresAt time.Time
}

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
	BlockCacheTTL           time.Duration // TTL for local blocklist cache (default 60s)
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
	blockCache     map[string]cacheEntry
	cacheMu        sync.RWMutex
	specValidator  *validation.SpecValidator
}

// SpecValidator returns the OpenAPI spec validator used by this client.
// Useful for exposing /api/argos/spec-status and /api/argos/validate
// admin endpoints in demo apps.
func (c *Client) SpecValidator() *validation.SpecValidator {
	return c.specValidator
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
		FlushInterval:          DefaultFlushInterval,
		AutoBlockOnBlock:       false,
		AutoBlockTTL:           1 * time.Hour,
		BlockCacheTTL:          DefaultBlockCacheTTL,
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
		blockCache:      make(map[string]cacheEntry),
	}

	specVal := validation.NewSpecValidator(cfg.BaseURL, cfg.APIKey, cfg.HTTPClient)
	if err := specVal.Initialize(); err != nil {
		log.Printf("[Argos-SDK] Spec validator will retry/initialize on demands: %v", err)
	}
	client.specValidator = specVal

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
		return nil // Don't fail initialization if auto-detection fails
	}

	var data struct {
		EnvironmentID string `json:"environment_id"`
	}
	if err := json.Unmarshal(respBody, &data); err == nil && data.EnvironmentID != "" {
		c.mu.Lock()
		c.config.EnvironmentID = data.EnvironmentID
		c.mu.Unlock()
	}

	return nil
}

func (c *Client) getHeaders() map[string]string {
	headers := map[string]string{
		"Content-Type":           "application/json",
		"X-API-Key":              c.config.APIKey,
		"User-Agent":             "argos-Go-SDK/1.0.0",
		"X-Argos-Schema-Version": "2",
	}

	c.mu.RLock()
	envID := c.config.EnvironmentID
	c.mu.RUnlock()

	if envID != "" {
		headers["X-Environment-ID"] = envID
	}

	return headers
}

func (c *Client) sleep(d time.Duration) {
	time.Sleep(d)
}

func (c *Client) request(method, endpoint string, body interface{}) ([]byte, error) {
	if c.circuitBreaker.IsOpen() {
		return nil, utils.NewArgosCircuitOpenError("Circuit breaker is open. Too many recent failures.")
	}

	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
	}

	url := c.config.BaseURL + endpoint
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		var requestBody io.Reader
		if bodyBytes != nil {
			requestBody = bytes.NewReader(bodyBytes)
		}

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
	c.mu.RLock()
	envID := c.config.EnvironmentID
	c.mu.RUnlock()

	normalizedMetadata := c.normalizeMetadata(payload, metadata)
	c.validateSpecLocally(payload, normalizedMetadata)

	if err := c.validateEvent(normalizedMetadata); err != nil {
		return nil, err
	}

	data := map[string]interface{}{
		"payload":  payload,
		"metadata": normalizedMetadata,
	}

	respBody, err := c.request("POST", "/api/v1/ingest", data)
	if err != nil {
		return nil, err
	}

	var respMap map[string]interface{}
	if err := json.Unmarshal(respBody, &respMap); err != nil {
		return nil, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	id := ""
	if v, ok := respMap["id"].(string); ok {
		id = v
	} else if v, ok := respMap["event_id"].(string); ok {
		id = v
	}

	verdict := ""
	if v, ok := respMap["signal"].(string); ok {
		verdict = v
	} else if v, ok := respMap["verdict"].(string); ok {
		verdict = v
	}

	reason := ""
	if v, ok := respMap["reason"].(string); ok {
		reason = v
	} else if v, ok := respMap["recommended_action"].(string); ok {
		reason = v
	}

	score := 0.0
	if v, ok := respMap["anomaly_score"].(float64); ok {
		score = v
	} else if v, ok := respMap["confidence"].(float64); ok {
		score = v
	}

	event := &models.Event{
		ID:       id,
		EventID:  id,
		Signal:   verdict,
		Payload:  payload,
		Decision: &models.Decision{Verdict: verdict, Reason: reason},
	}

	if score > 0 {
		event.Decision.Reason = fmt.Sprintf("anomaly_score=%.2f %s", score, reason)
	}

	// Auto-block IP if verdict is BLOCK and auto-block is enabled
	if c.config.AutoBlockOnBlock && (verdict == "BLOCK" || verdict == "block") {
		if clientIP, ok := normalizedMetadata["client_ip"]; ok && clientIP != "" {
			if envID == "" {
				envID, _ = normalizedMetadata["env_id"]
			}
			if envID != "" {
				go func(ip, envID string) {
					c.BlockIP(ip, envID, "auto_blocked: ML verdict")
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
	if m["client_ip"] == "" {
		if m["ipAddress"] != "" {
			m["client_ip"] = m["ipAddress"]
		} else if ip, ok := payload["ip_address"].(string); ok {
			m["client_ip"] = ip
		} else if actor, ok := payload["actor"].(map[string]interface{}); ok {
			if ip, ok := actor["ip"].(string); ok {
				m["client_ip"] = ip
			}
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
		userID := ""
		if uid, ok := payload["user_id"].(string); ok && uid != "" {
			userID = uid
		} else if actor, ok := payload["actor"].(map[string]interface{}); ok {
			if uid, ok := actor["user_id"].(string); ok {
				userID = uid
			}
		}

		if userID != "" {
			m["externalID"] = userID
		} else {
			m["externalID"] = "anonymous"
		}
	}

	return m
}

func (c *Client) validateEvent(metadata map[string]string) error {
	result := validation.ValidateMetadata(metadata)
	if result.HasErrors() {
		return utils.NewArgosValidationErrorFromValidation(result.ToValidationError())
	}
	return nil
}

func (c *Client) validateBatchEvents(payloads []map[string]interface{}, metadata []map[string]string) error {
	for i := range payloads {
		if err := c.validateEvent(metadata[i]); err != nil {
			return fmt.Errorf("event %d: %w", i, err)
		}
	}
	return nil
}

// IngestBatch sends multiple events in a single request
func (c *Client) IngestBatch(payloads []map[string]interface{}, metadata []map[string]string) ([]models.Event, error) {
	c.mu.RLock()
	c.mu.RUnlock()

	formattedMetadata := make([]map[string]string, len(payloads))
	for i := range payloads {
		var m map[string]string
		if metadata != nil && i < len(metadata) {
			m = metadata[i]
		}
		formattedMetadata[i] = c.normalizeMetadata(payloads[i], m)
		c.validateSpecLocally(payloads[i], formattedMetadata[i])
	}

	if err := c.validateBatchEvents(payloads, formattedMetadata); err != nil {
		return nil, err
	}

	events := make([]map[string]interface{}, len(payloads))
	for i := range payloads {
		events[i] = map[string]interface{}{
			"payload":  payloads[i],
			"metadata": formattedMetadata[i],
		}
	}

	data := map[string]interface{}{
		"events": events,
	}

	respBody, err := c.request("POST", "/api/v1/ingest/batch", data)
	if err != nil {
		return nil, err
	}

	var response struct {
		EventIDs []string `json:"event_ids"`
		Status   string   `json:"status"`
	}
	if err := json.Unmarshal(respBody, &response); err != nil {
		return nil, fmt.Errorf("failed to unmarshal batch response: %w", err)
	}

	result := make([]models.Event, len(response.EventIDs))
	for i, id := range response.EventIDs {
		result[i] = models.Event{
			ID:      id,
			EventID: id,
			Signal:  "ACCEPTED",
		}
	}

	return result, nil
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

	normalizedMetadata := c.normalizeMetadata(payload, metadata)
	if err := c.validateEvent(normalizedMetadata); err != nil {
		fmt.Printf("[argos] QueueEvent: validation warning - %s\n", err)
	}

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
	cacheKey := "ip:" + ip
	c.cacheMu.RLock()
	if entry, ok := c.blockCache[cacheKey]; ok && time.Now().Before(entry.expiresAt) {
		c.cacheMu.RUnlock()
		return entry.blocked, entry.reason, nil
	}
	c.cacheMu.RUnlock()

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

	c.cacheMu.Lock()
	c.blockCache[cacheKey] = cacheEntry{
		blocked:   blocked,
		reason:    reason,
		expiresAt: time.Now().Add(c.config.BlockCacheTTL),
	}
	c.cacheMu.Unlock()

	return blocked, reason, nil
}

// IsUserBlocked checks if a user_id is blocked in argos
func (c *Client) IsUserBlocked(userID string) (bool, string, error) {
	cacheKey := "user:" + userID
	c.cacheMu.RLock()
	if entry, ok := c.blockCache[cacheKey]; ok && time.Now().Before(entry.expiresAt) {
		c.cacheMu.RUnlock()
		return entry.blocked, entry.reason, nil
	}
	c.cacheMu.RUnlock()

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

	c.cacheMu.Lock()
	c.blockCache[cacheKey] = cacheEntry{
		blocked:   blocked,
		reason:    reason,
		expiresAt: time.Now().Add(c.config.BlockCacheTTL),
	}
	c.cacheMu.Unlock()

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

func (c *Client) validateSpecLocally(payload map[string]interface{}, normalizedMetadata map[string]string) {
	if c.specValidator == nil {
		return
	}

	var method, path string
	var body []byte
	headers := make(http.Header)
	query := make(map[string][]string)

	if event, ok := payload["event"].(map[string]interface{}); ok {
		method, _ = event["method"].(string)
		path, _ = event["path"].(string)
	}

	if d, ok := payload["data"].(map[string]interface{}); ok {
		if h, ok := d["headers"].(map[string]string); ok {
			for k, v := range h {
				headers.Set(k, v)
			}
		}
		if q, ok := d["query"].(map[string]string); ok {
			for k, v := range q {
				query[k] = []string{v}
			}
		}
		if b, ok := d["body"].(string); ok {
			body = []byte(b)
		}
	}

	if method != "" && path != "" {
		if res, err := c.specValidator.Validate(method, path, headers, query, body); err == nil {
			if resBytes, err := json.Marshal(res); err == nil {
				normalizedMetadata["sdk_validation"] = string(resBytes)
				log.Printf("[Argos-SDK] Event validated locally: valid=%t route_matched=%t", res.Valid, res.RouteMatched)
			}
		} else {
			log.Printf("[Argos-SDK] Event local validation error: %v", err)
		}
	}
}
