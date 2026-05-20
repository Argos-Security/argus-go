package usecases

import (
	"encoding/json"
	"fmt"

	"gitlab.com/argossecops/argos-go/argos/application/services"
	"gitlab.com/argossecops/argos-go/argos/domain/models"
	"gitlab.com/argossecops/argos-go/argos/ports/outbound"
)

type BlockEntityUseCase struct {
	transport outbound.Transport
	interp    services.ResponseInterpreter
}

func NewBlockEntityUseCase(transport outbound.Transport) *BlockEntityUseCase {
	return &BlockEntityUseCase{transport: transport}
}

func (u *BlockEntityUseCase) BlockIP(ip, envID, reason string) (*models.BlocklistEntry, error) {
	return u.blockOne("ip", ip, envID, reason)
}

func (u *BlockEntityUseCase) BlockUser(userID, envID, reason string) (*models.BlocklistEntry, error) {
	return u.blockOne("user", userID, envID, reason)
}

func (u *BlockEntityUseCase) Unblock(entryID string) error {
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "DELETE", Endpoint: "/api/v1/admin/blocklist/" + entryID,
	})
	if err != nil {
		return err
	}
	_, err = u.interp.Interpret(res)
	return err
}

func (u *BlockEntityUseCase) List() ([]models.BlocklistEntry, error) {
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: "/api/v1/admin/blocklist",
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return nil, err
	}
	var out []models.BlocklistEntry
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist: %w", err)
	}
	return out, nil
}

func (u *BlockEntityUseCase) blockOne(kind, value, envID, reason string) (*models.BlocklistEntry, error) {
	data := map[string]interface{}{"type": kind, "value": value, "environment_id": envID}
	if reason != "" {
		data["reason"] = reason
	}
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "POST", Endpoint: "/api/v1/admin/blocklist", Body: data,
	})
	if err != nil {
		return nil, err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return nil, err
	}
	var entry models.BlocklistEntry
	if err := json.Unmarshal(body, &entry); err != nil {
		return nil, fmt.Errorf("failed to unmarshal blocklist entry: %w", err)
	}
	return &entry, nil
}
