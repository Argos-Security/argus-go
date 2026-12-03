/*
argos SDK - Chi Middleware

Provides middleware for Chi web framework.
*/
package middleware

import (
	"net/http"

	"github.com/Argos-Security/argus-go/argos"
)

// ChiMiddlewareConfig contains configuration for Chi middleware
type ChiMiddlewareConfig struct {
	Mode           string
	IncludeHeaders bool
	ExcludePaths   []string
	IdentityHeader string
}

// Chi returns a Chi middleware function
func Chi(client *argos.Client, config *ChiMiddlewareConfig) func(http.Handler) http.Handler {
	var httpConfig *HTTPConfig
	if config != nil {
		httpConfig = &HTTPConfig{
			Mode:           config.Mode,
			IncludeHeaders: config.IncludeHeaders,
			ExcludePaths:   config.ExcludePaths,
			IdentityHeader: config.IdentityHeader,
		}
	}
	return HTTP(client, httpConfig)
}
