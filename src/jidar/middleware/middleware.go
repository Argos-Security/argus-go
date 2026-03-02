/*
Jidar SDK - Middleware

Package middleware provides framework-specific middleware for Jidar security.

Usage:

	import (
		"jidar-go/src/jidar"
		"jidar-go/src/jidar/middleware"
	)

	// Create client
	client, _ := jidar.NewClient("jidar_env_...")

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
