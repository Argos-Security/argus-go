package usecases

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/domain/caching"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type BlockEntityUseCase struct {
	transport outbound.Transport
	interp    services.ResponseInterpreter
	cache     *caching.BlocklistCache
}

func NewBlockEntityUseCase(transport outbound.Transport, cache ...*caching.BlocklistCache) *BlockEntityUseCase {
	u := &BlockEntityUseCase{transport: transport}
	if len(cache) > 0 {
		u.cache = cache[0]
	}
	return u
}

func (u *BlockEntityUseCase) BlockIP(ip, envID, reason string) (*models.BlocklistEntry, error) {
	return u.blockIPWithTTL(ip, envID, reason, 0)
}

func (u *BlockEntityUseCase) blockIPWithTTL(ip, envID, reason string, ttl time.Duration) (*models.BlocklistEntry, error) {
	entry, err := u.blockOne("ip", ip, envID, reason)
	if err == nil && u.cache != nil {
		u.cache.SetWithTTL("ip:"+ip, true, reason, ttl)
	}
	return entry, err
}

func (u *BlockEntityUseCase) BlockUser(userID, envID, reason string) (*models.BlocklistEntry, error) {
	entry, err := u.blockOne("user", userID, envID, reason)
	if err == nil && u.cache != nil {
		u.cache.Set("user:"+userID, true, reason)
	}
	return entry, err
}

func (u *BlockEntityUseCase) Unblock(entryID string) error {
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "DELETE", Endpoint: "/api/v1/admin/blocklist/" + entryID,
	})
	if err != nil {
		return err
	}
	_, err = u.interp.Interpret(res)
	if err == nil && u.cache != nil {
		u.cache.Clear()
	}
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
