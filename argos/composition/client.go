// Package composition wires every domain piece + use case behind a
// single, friendly Client surface.
package composition

import (
	stdHttp "net/http"
	"sync"

	"github.com/Argos-Security/argus-go/argos/adapters/http"
	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/application/usecases"
	"github.com/Argos-Security/argus-go/argos/domain/caching"
	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/domain/resilience"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// Client is the composition root.
type Client struct {
	cfg   *configuration.Config
	mu    sync.RWMutex
	envID string

	transport outbound.Transport
	spec      *services.SpecValidationService

	ingest   *usecases.IngestEventUseCase
	batch    *usecases.IngestBatchUseCase
	check    *usecases.CheckAccessUseCase
	block    *usecases.BlockEntityUseCase
	decision *usecases.GetDecisionUseCase
	detect   *usecases.DetectEnvironmentUseCase
	health   *usecases.HealthCheckUseCase
	queue    *usecases.EventQueueUseCase
}

// Ports lets advanced consumers swap outbound implementations (transport,
// spec source, clock, diagnostics). Pass nil for any field to use defaults.
type Ports struct {
	Transport   outbound.Transport
	SpecSource  outbound.SpecSource
	Clock       outbound.Clock
	Diagnostics outbound.Diagnostics
	HTTPClient  *stdHttp.Client // only used when Transport is nil
}

func NewClient(cfg *configuration.Config, ports Ports) *Client {
	c := &Client{cfg: cfg, envID: cfg.EnvironmentID}

	if ports.Diagnostics == nil {
		ports.Diagnostics = cfg.Diagnostics
	}
	if ports.Diagnostics == nil {
		ports.Diagnostics = outbound.LogDiagnostics{}
	}
	if ports.Clock == nil {
		ports.Clock = outbound.SystemClock{}
	}

	breaker := resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{
		Threshold: cfg.CircuitBreakerThreshold,
		Timeout:   cfg.CircuitBreakerTimeout,
	})
	cache := caching.NewBlocklistCache(cfg.BlockCacheTTL)

	envGetter := func() string {
		c.mu.RLock()
		defer c.mu.RUnlock()
		return c.envID
	}
	envSetter := func(v string) {
		c.mu.Lock()
		c.envID = v
		c.cfg.EnvironmentID = v
		c.mu.Unlock()
	}

	if ports.Transport == nil {
		ports.Transport = http.NewHTTPTransport(cfg, ports.HTTPClient, breaker, envGetter)
	}
	c.transport = ports.Transport

	if ports.SpecSource == nil {
		ports.SpecSource = http.NewHTTPSpecSource(c.transport)
	}

	c.spec = services.NewSpecValidationService(ports.SpecSource, ports.Clock, ports.Diagnostics, cfg.SpecCacheTTL)
	c.block = usecases.NewBlockEntityUseCase(c.transport, cache)
	c.ingest = usecases.NewIngestEventUseCase(cfg, c.transport, c.spec, cache, breaker, c.block, ports.Diagnostics, envGetter)
	c.batch = usecases.NewIngestBatchUseCase(cfg, c.transport, envGetter)
	c.check = usecases.NewCheckAccessUseCase(c.transport, cache, breaker)
	c.decision = usecases.NewGetDecisionUseCase(c.transport)
	c.detect = usecases.NewDetectEnvironmentUseCase(c.transport, envSetter, envGetter, ports.Diagnostics)
	c.health = usecases.NewHealthCheckUseCase(c.transport)
	c.queue = usecases.NewEventQueueUseCase(cfg, c.ingest, c.batch, ports.Diagnostics)

	// Fire-and-forget bootstrap — parity with Rust/C#/Dart.
	go c.spec.Initialize()
	go c.detect.Execute()

	if cfg.FlushInterval > 0 {
		c.queue.Start()
	}
	return c
}

// ─── Public API ─────────────────────────────────────────────────────────

func (c *Client) Config() *configuration.Config                  { return c.cfg }
func (c *Client) SpecValidator() *services.SpecValidationService { return c.spec }
func (c *Client) EnvironmentID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.envID
}

func (c *Client) Initialize() error { c.detect.Execute(); return nil }

func (c *Client) Ingest(payload map[string]interface{}, metadata map[string]string) (*models.Event, error) {
	return c.ingest.Execute(payload, metadata)
}
func (c *Client) IngestBatch(p []map[string]interface{}, m []map[string]string) ([]models.Event, error) {
	return c.batch.Execute(p, m)
}
func (c *Client) GetDecision(eventID string) (*models.Decision, error) {
	return c.decision.Execute(eventID)
}

func (c *Client) QueueEvent(payload map[string]interface{}, metadata map[string]string) {
	c.queue.Enqueue(payload, metadata)
}
func (c *Client) FlushQueue() ([]models.Event, error) { return c.queue.Flush() }

func (c *Client) IsBlocked(ip string) (bool, string, error) { return c.check.IsIPBlocked(ip) }
func (c *Client) IsUserBlocked(userID string) (bool, string, error) {
	return c.check.IsUserBlocked(userID)
}
func (c *Client) CheckAccess(ip, userID string) (*models.BlockStatus, error) {
	return c.check.CheckAccess(ip, userID)
}

func (c *Client) BlockIP(ip, envID, reason string) (*models.BlocklistEntry, error) {
	return c.block.BlockIP(ip, envID, reason)
}
func (c *Client) BlockUser(uid, envID, reason string) (*models.BlocklistEntry, error) {
	return c.block.BlockUser(uid, envID, reason)
}
func (c *Client) Unblock(entryID string) error                   { return c.block.Unblock(entryID) }
func (c *Client) GetBlocklist() ([]models.BlocklistEntry, error) { return c.block.List() }

func (c *Client) HealthCheck() (map[string]interface{}, error) { return c.health.Execute() }

func (c *Client) Close() error { c.queue.Stop(); return nil }
