/*
argos SDK - Middleware

Package middleware provides framework-specific middleware for argos security.

Usage:

	import (
		"github.com/argos-sdk/argos-go/argos"
		"github.com/argos-sdk/argos-go/middleware"
	)

	// Create client
	client, _ := argos.NewClient("api_key")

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
