package usecases

import (
	"encoding/json"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

// DetectEnvironmentUseCase fires a best-effort GET /api/v1/me.
type DetectEnvironmentUseCase struct {
	transport outbound.Transport
	setEnv    func(string)
	getEnv    func() string
	diag      outbound.Diagnostics
	interp    services.ResponseInterpreter
}

func NewDetectEnvironmentUseCase(
	transport outbound.Transport,
	setEnv func(string),
	getEnv func() string,
	diag outbound.Diagnostics,
) *DetectEnvironmentUseCase {
	return &DetectEnvironmentUseCase{transport: transport, setEnv: setEnv, getEnv: getEnv, diag: diag}
}

func (u *DetectEnvironmentUseCase) Execute() {
	if u.getEnv() != "" {
		return
	}
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: "/api/v1/me",
	})
	if err != nil {
		u.diag.Warnf("Could not auto-detect environment_id: %v", err)
		return
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		u.diag.Warnf("Could not auto-detect environment_id: %v", err)
		return
	}
	var data struct {
		EnvironmentID string `json:"environment_id"`
	}
	if err := json.Unmarshal(body, &data); err == nil && data.EnvironmentID != "" {
		u.setEnv(data.EnvironmentID)
		u.diag.Infof("Auto-detected environment_id: %s", data.EnvironmentID)
	}
}
