// Package argos is the public surface of the Argos Security SDK.
//
// Internally, the SDK follows Hexagonal Architecture:
//   - domain/        pure logic, no I/O
//   - ports/         interfaces (inbound + outbound)
//   - application/   services + use cases composing the ports
//   - adapters/http/ concrete outbound port implementations (net/http)
//   - composition/   Client facade
//
// This file keeps the historical public API (`Client`, `Config`,
// `NewClient`, `WithX` options) stable for downstream consumers.
package argos

import (
	stdHttp "net/http"
	"time"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/composition"
	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// ─── Public defaults (kept for backwards compat) ────────────────────────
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

// RetryStrategy is an alias for `configuration.RetryStrategy`.
type RetryStrategy = configuration.RetryStrategy

const (
	RetryStrategyNone        = configuration.RetryStrategyNone
	RetryStrategyLinear      = configuration.RetryStrategyLinear
	RetryStrategyExponential = configuration.RetryStrategyExponential
)

// Config is an alias for `configuration.Config`.
type Config = configuration.Config

// Option is a functional option for Client construction.
type Option func(*Config)

// Client is the public facade. Internally wraps composition.Client.
type Client struct {
	cc *composition.Client
}

// SpecValidator returns the OpenAPI spec-validation service.
func (c *Client) SpecValidator() *services.SpecValidationService { return c.cc.SpecValidator() }

type argosErr struct{ msg string }

func (e *argosErr) Error() string { return e.msg }

// NewClient constructs an Argos client.
func NewClient(apiKey string, opts ...Option) (*Client, error) {
	if apiKey == "" {
		return nil, &argosErr{"api key is required"}
	}
	cfg := configuration.Defaults()
	cfg.APIKey = apiKey
	for _, opt := range opts {
		opt(&cfg)
	}
	cfg.UserAgent = "argos-Go-SDK/" + Version
	cc := composition.NewClient(&cfg, composition.Ports{HTTPClient: cfg.HTTPClient})
	return &Client{cc: cc}, nil
}

// ─── Options ────────────────────────────────────────────────────────────

func WithBaseURL(url string) Option            { return func(c *Config) { c.BaseURL = url } }
func WithTimeout(t time.Duration) Option       { return func(c *Config) { c.Timeout = t } }
func WithMaxRetries(n int) Option              { return func(c *Config) { c.MaxRetries = n } }
func WithRetryStrategy(s RetryStrategy) Option { return func(c *Config) { c.RetryStrategy = s } }
func WithHTTPClient(client *stdHttp.Client) Option {
	return func(c *Config) { c.HTTPClient = client }
}
func WithDiagnostics(d outbound.Diagnostics) Option {
	return func(c *Config) { c.Diagnostics = d }
}
func WithAutoBlock(enabled bool, ttl ...time.Duration) Option {
	return func(c *Config) {
		c.AutoBlockOnBlock = enabled
		if len(ttl) > 0 {
			c.AutoBlockTTL = ttl[0]
		}
	}
}
func WithTrustedProxies(p []string) Option { return func(c *Config) { c.TrustedProxies = p } }
func WithEnvironmentID(id string) Option   { return func(c *Config) { c.EnvironmentID = id } }
func WithFlushInterval(d time.Duration) Option {
	return func(c *Config) { c.FlushInterval = d }
}
func WithQueueSize(n int) Option               { return func(c *Config) { c.QueueSize = n } }
func WithBatchSize(n int) Option               { return func(c *Config) { c.BatchSize = n } }
func WithBlockCacheTTL(d time.Duration) Option { return func(c *Config) { c.BlockCacheTTL = d } }
func WithSpecCacheTTL(d time.Duration) Option  { return func(c *Config) { c.SpecCacheTTL = d } }

// ─── Public API ─────────────────────────────────────────────────────────

func (c *Client) Config() *Config   { return c.cc.Config() }
func (c *Client) Initialize() error { return c.cc.Initialize() }

func (c *Client) Ingest(p map[string]interface{}, m map[string]string) (*models.Event, error) {
	return c.cc.Ingest(p, m)
}
func (c *Client) IngestBatch(p []map[string]interface{}, m []map[string]string) ([]models.Event, error) {
	return c.cc.IngestBatch(p, m)
}
func (c *Client) GetDecision(id string) (*models.Decision, error) { return c.cc.GetDecision(id) }

func (c *Client) QueueEvent(p map[string]interface{}, m map[string]string) { c.cc.QueueEvent(p, m) }
func (c *Client) FlushQueue() ([]models.Event, error)                      { return c.cc.FlushQueue() }

func (c *Client) IsBlocked(ip string) (bool, string, error)      { return c.cc.IsBlocked(ip) }
func (c *Client) IsUserBlocked(uid string) (bool, string, error) { return c.cc.IsUserBlocked(uid) }
func (c *Client) CheckAccess(ip, uid string) (*models.BlockStatus, error) {
	return c.cc.CheckAccess(ip, uid)
}

func (c *Client) GetBlocklist() ([]models.BlocklistEntry, error) { return c.cc.GetBlocklist() }
func (c *Client) BlockIP(ip, envID, reason string) (*models.BlocklistEntry, error) {
	return c.cc.BlockIP(ip, envID, reason)
}
func (c *Client) BlockUser(uid, envID, reason string) (*models.BlocklistEntry, error) {
	return c.cc.BlockUser(uid, envID, reason)
}
func (c *Client) Unblock(entryID string) error { return c.cc.Unblock(entryID) }

func (c *Client) HealthCheck() (map[string]interface{}, error) { return c.cc.HealthCheck() }
func (c *Client) Close() error                                 { return c.cc.Close() }

// EnvironmentID accessor (used by middleware + auto-block).
func (c *Client) EnvironmentID() string { return c.cc.EnvironmentID() }
