# Argus Security SDK - Go

A production-grade Go SDK for Argus security services.

## Features

- **Security at AI Speed**: High-performance threat prevention for Go backends.
- **Zero Latency**: Native concurrency-optimized async ingestion.
- **Hybrid Security Model**: Switch between non-blocking visibility and sync enforcement.
- **Production Grade**: Battle-tested circuit breaker and exponential backoff.
- **Framework Native**: First-class middleware for Gin, Echo, Chi, and Fiber.

## Installation

```bash
go get github.com/Jidar0x0/argus-go/argus
```

## Quick Start

### Manual Integration

```go
package main

import (
	"fmt"
	"log"

	"github.com/Jidar0x0/argus-go/argus"
)

func main() {
	client, err := argus.NewClient("your-api-key")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	event, err := client.Ingest(
		map[string]interface{}{
			"event_type": "login",
			"user_id":    "user123",
			"ip_address": "192.168.1.1",
			"status":     "success",
		},
		map[string]string{"source": "my-app"},
	)
	if err != nil {
		log.Fatal(err)
	}

	decision, err := client.GetDecision(event.ID)
	if err != nil {
		log.Fatal(err)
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
package main

import (
	"github.com/gin-gonic/gin"
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
)

func main() {
	client, _ := argus.NewClient("your-api-key")
	
	r := gin.Default()
	
	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{
		Mode:           "async",
		IncludeHeaders: true,
		ExcludePaths:   []string{"/health"},
	}))
	
	r.GET("/protected", func(c *gin.Context) {
		decision, _ := c.Get("argus_decision")
		c.JSON(200, gin.H{"verdict": decision.(*argus.Decision).Verdict})
	})
	
	r.Run(":8080")
}
```

### Echo

```go
package main

import (
	"github.com/labstack/echo/v4"
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
)

func main() {
	client, _ := argus.NewClient("your-api-key")
	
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
package main

import (
	"github.com/go-chi/chi/v5"
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
)

func main() {
	client, _ := argus.NewClient("your-api-key")
	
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
package main

import (
	"net/http"
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
	"github.com/gorilla/mux"
)

func main() {
	client, _ := argus.NewClient("your-api-key")
	
	router := mux.NewRouter()
	router.HandleFunc("/", handler)
	router.HandleFunc("/protected", protectedHandler)
	
	handler := middleware.HTTP(client, &middleware.HTTPConfig{
		Mode: "async",
	})(router)
	
	http.ListenAndServe(":8080", handler)
}
```

### Fiber

```go
package main

import (
	"github.com/gofiber/fiber/v2"
	"github.com/Jidar0x0/argus-go/argus"
	"github.com/Jidar0x0/argus-go/middleware"
)

func main() {
	client, _ := argus.NewClient("your-api-key")
	
	app := fiber.New()
	
	app.Use(middleware.Fiber(client, &middleware.FiberConfig{
		Mode: "async",
	}))
	
	app.Get("/", func(c *fiber.Ctx) error {
		return c.SendString("Hello, World!")
	})
	
	app.Listen(":8080")
}
```

## Client Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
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
	Mode:           "async",  // or "sync"
	IncludeHeaders: true,
	ExcludePaths:   []string{"/health", "/metrics"},
	IdentityHeader: "X-User-ID",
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
	"github.com/Jidar0x0/argus-go/argus"
)

_, err := client.Ingest(payload, nil)
if err != nil {
	switch {
	case errors.Is(err, &argus.AuthenticationError{}):
		fmt.Println("Invalid API key")
	case errors.Is(err, &argus.RateLimitError{}):
		fmt.Println("Rate limited")
	case errors.Is(err, &argus.CircuitOpenError{}):
		fmt.Println("Service unavailable")
	default:
		fmt.Println("Error:", err)
	}
}
```

## High Throughput

Use the event queue for high-throughput scenarios:

```go
for _, req := range requests {
	client.QueueEvent(map[string]interface{}{
		"event_type": "request",
		"path":       req.URL,
	}, nil)
}

events, err := client.FlushQueue()
if err != nil {
	// handle error
}
```

## License

MIT
