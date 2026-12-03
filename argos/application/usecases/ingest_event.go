// Package usecases is the orchestration layer — composes ports + domain.
package usecases

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/domain/caching"
	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/errors"
	"github.com/Argos-Security/argus-go/argos/domain/events"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/domain/resilience"
	"github.com/Argos-Security/argus-go/argos/domain/validation"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// EnvIDProvider lets the use case read the current (auto-detected) env_id.
type EnvIDProvider func() string

// IngestEventUseCase = normalize → validate → spec validate → transport → optional auto-block.
type IngestEventUseCase struct {
	cfg       *configuration.Config
	transport outbound.Transport
	spec      *services.SpecValidationService
	cache     *caching.BlocklistCache
	breaker   *resilience.CircuitBreaker
	block     *BlockEntityUseCase
	diag      outbound.Diagnostics
	envID     EnvIDProvider
	interp    services.ResponseInterpreter
}

func NewIngestEventUseCase(
	cfg *configuration.Config,
	transport outbound.Transport,
	spec *services.SpecValidationService,
	cache *caching.BlocklistCache,
	breaker *resilience.CircuitBreaker,
	block *BlockEntityUseCase,
	diag outbound.Diagnostics,
	envID EnvIDProvider,
) *IngestEventUseCase {
	return &IngestEventUseCase{
		cfg: cfg, transport: transport, spec: spec, cache: cache,
		breaker: breaker, block: block, diag: diag, envID: envID,
	}
}

func (u *IngestEventUseCase) Execute(
	payload map[string]interface{},
	metadata map[string]string,
) (*models.Event, error) {
	if u.breaker.IsOpen() {
		return nil, errors.NewCircuitOpenError("Circuit breaker is open. Too many recent failures.")
	}

	meta := events.NormalizeMetadata(payload, metadata, u.envID())

	// Metadata validation
	if r := validation.ValidateMetadata(meta); r.HasErrors() {
		ve := r.ToValidationError()
		return nil, &errors.ArgosValidationError{
			Message: ve.Error(),
			Errors:  convertFieldErrors(ve.Errors),
		}
	}

	// The ingestion parser requires a v2 event and an environment header.
	// Enforce both client-side so callers get a named error, not a 400.
	if meta["env_id"] == "" {
		return nil, &errors.ArgosValidationError{
			Message: "env_id is required (set WithEnvironmentID or wait for auto-detection)",
		}
	}
	v2Payload, nerr := events.NormalizeEventPayload(payload, meta["client_ip"])
	if nerr != nil {
		return nil, &errors.ArgosValidationError{Message: nerr.Error()}
	}

	u.attachSpecValidation(v2Payload, meta)

	res, err := u.transport.Send(outbound.TransportRequest{
		Method:   "POST",
		Endpoint: "/api/v1/ingest",
		Body:     map[string]interface{}{"payload": v2Payload, "metadata": meta},
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.InterpretIngest(res)
	if err != nil {
		return nil, err
	}

	var respMap map[string]interface{}
	if err := json.Unmarshal(body, &respMap); err != nil {
		return nil, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	event := unmarshalEvent(respMap, v2Payload)

	if u.cfg.AutoBlockOnBlock && event.IsBlocked() {
		u.queueAutoBlock(meta)
	}
	return event, nil
}

func (u *IngestEventUseCase) attachSpecValidation(
	payload map[string]interface{},
	meta map[string]string,
) {
	if u.spec == nil || !u.spec.IsLoaded() {
		return
	}

	var method, path string
	headers := http.Header{}
	query := map[string][]string{}
	var body []byte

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

	if method == "" || path == "" {
		return
	}
	result, err := u.spec.Validate(method, path, headers, query, body)
	if err != nil {
		u.diag.Warnf("Event local validation error: %v", err)
		return
	}
	if result == nil {
		return
	}
	if bs, err := json.Marshal(result); err == nil {
		meta["sdk_validation"] = string(bs)
	}
}

func (u *IngestEventUseCase) queueAutoBlock(meta map[string]string) {
	ip := meta["client_ip"]
	if ip == "" {
		return
	}
	envID := meta["env_id"]
	if envID == "" {
		envID = u.envID()
	}
	u.cache.SetWithTTL("ip:"+ip, true, "Auto-blocked: BLOCK verdict", u.cfg.AutoBlockTTL)
	if envID == "" {
		return
	}
	go func() {
		if _, err := u.block.blockIPWithTTL(ip, envID, "Auto-blocked: BLOCK verdict", u.cfg.AutoBlockTTL); err != nil {
			u.diag.Errorf("auto-block failed for IP %s: %v", ip, err)
		}
	}()
}

// ─── small helpers ──────────────────────────────────────────────────────

func convertFieldErrors(errs []validation.FieldError) []errors.ValidationFieldError {
	out := make([]errors.ValidationFieldError, len(errs))
	for i, e := range errs {
		out[i] = errors.ValidationFieldError{Field: e.Field, Message: e.Message}
	}
	return out
}

func unmarshalEvent(respMap map[string]interface{}, payload map[string]interface{}) *models.Event {
	id, _ := respMap["id"].(string)
	if id == "" {
		id, _ = respMap["event_id"].(string)
	}
	verdict, _ := respMap["signal"].(string)
	if verdict == "" {
		verdict, _ = respMap["verdict"].(string)
	}
	reason, _ := respMap["reason"].(string)
	if reason == "" {
		reason, _ = respMap["recommended_action"].(string)
	}
	score, _ := respMap["anomaly_score"].(float64)
	if score == 0 {
		score, _ = respMap["confidence"].(float64)
	}
	return &models.Event{
		ID:           id,
		EventID:      id,
		Signal:       verdict,
		AnomalyScore: score,
		Payload:      payload,
		Decision:     &models.Decision{Verdict: verdict, Reason: reason},
	}
}
