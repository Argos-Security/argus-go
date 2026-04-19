/*
Jidar SDK - Middleware

Package middleware provides framework-specific middleware for Jidar security.

Usage:

	import (
		"github.com/Jidar0x0/argus-go/argus"
		"github.com/Jidar0x0/argus-go/argus/middleware"
	)

	// Create client
	client, _ := argus.NewClient("argus_env_...")

	// Gin
	r := gin.Default()
	r.Use(middleware.Gin(client, nil))

	// Echo
	e := echo.New()
	e.Use(middleware.Echo(client, nil))

	// Chi
	r := chi.NewMux()
	r.Use(middleware.Chi(client, nil))
*/
package middleware
