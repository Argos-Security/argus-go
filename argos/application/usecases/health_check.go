package usecases

import (
	"encoding/json"
	"fmt"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type HealthCheckUseCase struct {
	transport outbound.Transport
	interp    services.ResponseInterpreter
}

func NewHealthCheckUseCase(transport outbound.Transport) *HealthCheckUseCase {
	return &HealthCheckUseCase{transport: transport}
}

func (u *HealthCheckUseCase) Execute() (map[string]interface{}, error) {
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: "/health",
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("failed to unmarshal health: %w", err)
	}
	return out, nil
}
