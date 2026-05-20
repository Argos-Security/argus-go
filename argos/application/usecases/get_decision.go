package usecases

import (
	"encoding/json"
	"fmt"

	"gitlab.com/argossecops/argos-go/argos/application/services"
	"gitlab.com/argossecops/argos-go/argos/domain/models"
	"gitlab.com/argossecops/argos-go/argos/ports/outbound"
)

type GetDecisionUseCase struct {
	transport outbound.Transport
	interp    services.ResponseInterpreter
}

func NewGetDecisionUseCase(transport outbound.Transport) *GetDecisionUseCase {
	return &GetDecisionUseCase{transport: transport}
}

func (u *GetDecisionUseCase) Execute(eventID string) (*models.Decision, error) {
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: "/api/v1/events/" + eventID + "/decision",
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return nil, err
	}
	var d models.Decision
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("failed to unmarshal decision: %w", err)
	}
	return &d, nil
}
