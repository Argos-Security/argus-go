package usecases

import (
	"encoding/json"
	"fmt"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/errors"
	"github.com/Argos-Security/argus-go/argos/domain/events"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/domain/validation"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type IngestBatchUseCase struct {
	cfg       *configuration.Config
	transport outbound.Transport
	envID     EnvIDProvider
	interp    services.ResponseInterpreter
}

func NewIngestBatchUseCase(cfg *configuration.Config, transport outbound.Transport, envID EnvIDProvider) *IngestBatchUseCase {
	return &IngestBatchUseCase{cfg: cfg, transport: transport, envID: envID}
}

func (u *IngestBatchUseCase) Execute(
	payloads []map[string]interface{},
	metadatas []map[string]string,
) ([]models.Event, error) {
	if u.envID() == "" {
		return nil, &errors.ArgosValidationError{
			Message: "env_id is required (set WithEnvironmentID or wait for auto-detection)",
		}
	}
	formatted := make([]map[string]string, len(payloads))
	wire := make([]map[string]interface{}, len(payloads))
	for i, p := range payloads {
		var m map[string]string
		if metadatas != nil && i < len(metadatas) {
			m = metadatas[i]
		}
		formatted[i] = events.NormalizeMetadata(p, m, u.envID())
		if r := validation.ValidateMetadata(formatted[i]); r.HasErrors() {
			ve := r.ToValidationError()
			return nil, fmt.Errorf("event %d: %w", i, &errors.ArgosValidationError{
				Message: ve.Error(),
				Errors:  convertFieldErrors(ve.Errors),
			})
		}
		v2, nerr := events.NormalizeEventPayload(p, formatted[i]["client_ip"])
		if nerr != nil {
			return nil, fmt.Errorf("event %d: %w", i, &errors.ArgosValidationError{
				Message: nerr.Error(),
			})
		}
		wire[i] = map[string]interface{}{"payload": v2, "metadata": formatted[i]}
	}

	res, err := u.transport.Send(outbound.TransportRequest{
		Method:   "POST",
		Endpoint: "/api/v1/ingest/batch",
		Body:     map[string]interface{}{"events": wire},
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return nil, err
	}

	var resp struct {
		EventIDs []string `json:"event_ids"`
		Status   string   `json:"status"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal batch response: %w", err)
	}

	result := make([]models.Event, len(resp.EventIDs))
	for i, id := range resp.EventIDs {
		result[i] = models.Event{ID: id, EventID: id, Signal: "ACCEPTED"}
	}
	return result, nil
}
