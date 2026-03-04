# Jidar Security SDK - Go

A production-grade Go SDK for Jidar security services.

## Features

- **Security at AI Speed**: High-performance threat prevention for Go backends.
- **Zero Latency**: Native concurrency-optimized async ingestion.
- **Hybrid Security Model**: Switch between non-blocking visibility and sync enforcement.
- **Production Grade**: Battle-tested circuit breaker and exponential backoff.
- **Framework Native**: First-class middleware for Gin, Echo, Chi, and Fiber.

## Installation

```bash
go get jidar-go/src/jidar
```

## Quick Start

### Manual Integration

```go
package main

import (
	"fmt"
	"jidar-go/src/jidar"
)

func main() {
	// Create client
	client, err := jidar.NewClient("jidar_env_your_api_key")
	if err != nil {
		panic(err)
	}
	defer client.Close()

	// Ingest event
	event, err := client.Ingest(
		map[string]interface{}{
			"event_type": "login",
			"user_id":   "user123",
			"ip_address": "192.168.1.1",
			"status":    "success",
		},
		map[string]string{"source": "my-app"},
	)
	if err != nil {
		panic(err)
	}

	// Get decision
	decision, err := client.GetDecision(event.ID)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Verdict: %s\n", decision.Verdict)
	if decision.Verdict == "block" {
		fmt.Printf("Reason: %s\n", decision.Reason)
	}
}
```

## Middleware

### Gin

```go
import (
	"github.com/gin-gonic/gin"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	client, _ := jidar.NewClient("jidar_env_...")
	
	r := gin.Default()
	
	// Add middleware (async mode - non-blocking)
	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{
		Mode:            "async",
		IncludeHeaders:  true,
		ExcludePaths:    []string{"/health"},
	}))
	
	// Or sync mode (waits for decision)
	// r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{Mode: "sync"}))
	
	r.GET("/protected", func(c *gin.Context) {
		decision, _ := c.Get("jidar_decision")
		c.JSON(200, gin.H{"verdict": decision.(*jidar.Decision).Verdict})
	})
	
	r.Run(":8080")
}
```

### Echo

```go
import (
	"github.com/labstack/echo/v4"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	client, _ := jidar.NewClient("jidar_env_...")
	
	e := echo.New()
	e.Use(middleware.Echo(client, nil))
	
	e.GET("/hello", func(c echo.Context) error {
		return c.String(200, "Hello, World!")
	})
	
	e.Start(":8080")
}
```

### Chi

```go
import (
	"github.com/go-chi/chi/v5"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	client, _ := jidar.NewClient("jidar_env_...")
	
	r := chi.NewMux()
	r.Use(middleware.Chi(client, nil))
	
	r.Get("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Hello, World!"))
	})
	
	http.ListenAndServe(":8080", r)
}
```

### Standard Library HTTP (net/http)

Works with any `http.Handler` based router, including gorilla/mux.

```go
import (
	"net/http"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
	
	"github.com/gorilla/mux"
)

func main() {
	client, _ := jidar.NewClient("jidar_env_...")
	
	// Create mux router
	router := mux.NewRouter()
	router.HandleFunc("/", handler)
	router.HandleFunc("/protected", protectedHandler)
	
	// Wrap with Jidar middleware
	handler := middleware.HTTP(client, &middleware.HTTPConfig{
		Mode:  "async",
	})(router)
	
	http.ListenAndServe(":8080", handler)
}
```

### Fiber

```go
import (
	"github.com/gofiber/fiber/v2"
	"jidar-go/src/jidar"
	"jidar-go/src/jidar/middleware"
)

func main() {
	client, _ := jidar.NewClient("jidar_env_...")
	
	app := fiber.New()
	
	app.Use(middleware.Fiber(client, &middleware.FiberConfig{
		Mode:  "async",
	}))
	
	app.Get("/", func(c *fiber.Ctx) error {
		return c.SendString("Hello, World!")
	})
	
	app.Listen(":8080")
}
```

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `WithBaseURL(url)` | string | `http://localhost:7656` | Jidar API base URL |
| `WithTimeout(d)` | `time.Duration` | `30s` | Request timeout |
| `WithMaxRetries(n)` | int | `3` | Maximum retry attempts |
| `WithRetryStrategy(s)`| `RetryStrategy`| `Exponential` | `Linear` or `Exponential` |
| `WithHTTPClient(c)` | `*http.Client`| (default) | Custom HTTP client |
| `WithQueueSize(n)` | int | `1000` | Event queue size |
| `WithCircuitBreakerThreshold(n)`| int | `5` | Failures before circuit opens |
| `WithCircuitBreakerTimeout(d)` | `time.Duration` | `60s` | Circuit reset timeout |

## Middleware Options

```go
// Gin
&middleware.GinMiddlewareConfig{
	Mode:            "async",  // or "sync"
	IncludeHeaders:  true,
	ExcludePaths:    []string{"/health", "/metrics"},
	IdentityHeader:  "X-User-ID",
}

// Echo
&middleware.EchoMiddlewareConfig{
	Mode:           "async",
	IncludeHeaders: true,
	ExcludePaths:   []string{"/health"},
	IdentityHeader: "X-User-ID",
}

// Chi
&middleware.ChiMiddlewareConfig{
	Mode:           "async",
	IncludeHeaders: true,
	ExcludePaths:   []string{"/health"},
	IdentityHeader: "X-User-ID",
}
```

## Error Handling

```go
import (
	"errors"
	"jidar-go/src/jidar"
)

_, err := client.Ingest(payload, nil)
if err != nil {
	switch {
	case errors.Is(err, &jidar.JidarAuthenticationError{}):
		fmt.Println("Invalid API key")
	case errors.Is(err, &jidar.JidarRateLimitError{}):
		fmt.Println("Rate limited")
	case errors.Is(err, &jidar.JidarCircuitOpenError{}):
		fmt.Println("Service unavailable")
	default:
		fmt.Println("Error:", err)
	}
}
```

## High Throughput

Use the event queue for high-throughput scenarios:

```go
// Queue events (non-blocking)
for _, req := range requests {
	client.QueueEvent(map[string]interface{}{
		"event_type": "request",
		"path":       req.URL,
	}, nil)
}

// Flush when convenient
events, err := client.FlushQueue()
if err != nil {
	// handle error
}
```

## License

MIT
