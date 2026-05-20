package usecases

import (
	"encoding/json"
	"fmt"

	"gitlab.com/argossecops/argos-go/argos/application/services"
	"gitlab.com/argossecops/argos-go/argos/domain/configuration"
	"gitlab.com/argossecops/argos-go/argos/domain/errors"
	"gitlab.com/argossecops/argos-go/argos/domain/events"
	"gitlab.com/argossecops/argos-go/argos/domain/models"
	"gitlab.com/argossecops/argos-go/argos/domain/validation"
	"gitlab.com/argossecops/argos-go/argos/ports/outbound"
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
	formatted := make([]map[string]string, len(payloads))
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
	}

	wire := make([]map[string]interface{}, len(payloads))
	for i := range payloads {
		wire[i] = map[string]interface{}{"payload": payloads[i], "metadata": formatted[i]}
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
