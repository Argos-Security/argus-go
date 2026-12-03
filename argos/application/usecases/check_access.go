package usecases

import (
	"encoding/json"
	"fmt"

	"github.com/Argos-Security/argus-go/argos/application/services"
	"github.com/Argos-Security/argus-go/argos/domain/caching"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/domain/resilience"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type CheckAccessUseCase struct {
	transport outbound.Transport
	cache     *caching.BlocklistCache
	breaker   *resilience.CircuitBreaker
	interp    services.ResponseInterpreter
}

func NewCheckAccessUseCase(transport outbound.Transport, cache *caching.BlocklistCache, breaker *resilience.CircuitBreaker) *CheckAccessUseCase {
	return &CheckAccessUseCase{transport: transport, cache: cache, breaker: breaker}
}

func (u *CheckAccessUseCase) IsIPBlocked(ip string) (bool, string, error) {
	return u.query("ip:"+ip, "/api/v1/admin/blocklist/ip/check", map[string]string{"ip": ip})
}

func (u *CheckAccessUseCase) IsUserBlocked(userID string) (bool, string, error) {
	return u.query("user:"+userID, "/api/v1/admin/blocklist/user/check", map[string]string{"user_id": userID})
}

func (u *CheckAccessUseCase) CheckAccess(ip, userID string) (*models.BlockStatus, error) {
	status := &models.BlockStatus{}
	if ip != "" {
		blocked, reason, err := u.IsIPBlocked(ip)
		if err != nil {
			return nil, fmt.Errorf("failed to check IP block status: %w", err)
		}
		status.IPBlocked = blocked
		status.IPReason = reason
		if blocked {
			status.Blocked = true
			status.BlockReason = reason
		}
	}
	if userID != "" {
		blocked, reason, err := u.IsUserBlocked(userID)
		if err != nil {
			return nil, fmt.Errorf("failed to check user block status: %w", err)
		}
		status.UserBlocked = blocked
		status.UserReason = reason
		if blocked {
			status.Blocked = true
			if status.BlockReason == "" {
				status.BlockReason = reason
			} else {
				status.BlockReason += "; " + reason
			}
		}
	}
	return status, nil
}

func (u *CheckAccessUseCase) query(cacheKey, endpoint string, query map[string]string) (bool, string, error) {
	if blocked, reason, ok := u.cache.Get(cacheKey); ok {
		return blocked, reason, nil
	}
	if u.breaker.IsOpen() {
		return false, "", nil
	}
	res, err := u.transport.Send(outbound.TransportRequest{
		Method: "GET", Endpoint: endpoint, Query: query,
	})
	if err != nil {
		return false, "", err
	}
	body, err := u.interp.Interpret(res)
	if err != nil {
		return false, "", err
	}
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return false, "", fmt.Errorf("failed to unmarshal response: %w", err)
	}
	blocked, _ := result["blocked"].(bool)
	reason, _ := result["reason"].(string)
	u.cache.Set(cacheKey, blocked, reason)
	return blocked, reason, nil
}
