# 🛡️ argos SDK for Go

[![Go Reference](https://pkg.go.dev/badge/gitlab.com/argossecops/argos-go.svg)](https://pkg.go.dev/gitlab.com/argossecops/argos-go)
[![Go Report Card](https://goreportcard.com/badge/gitlab.com/argossecops/argos-go)](https://goreportcard.com/report/gitlab.com/argossecops/argos-go)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**argos** is a production-grade security SDK designed for real-time threat detection, fraud prevention, and automated response. It monitors incoming requests, scores risk using advanced ML models, and enables you to block threats either instantly or asynchronously.

---

## ✨ Key Features

- **🚀 High Leverage**: Zero-config initialization with auto-environment detection.
- **⚡ Background Processing**: Automatic event batching and flushing with zero impact on request latency.
- **🛡️ Multi-Framework Support**: First-class middleware for **Gin, Echo, Chi, Fiber**, and standard `net/http`.
- **🔄 Resilience Built-in**: Circuit breakers, exponential backoff, and thread-safe event queuing.
- **🧩 Deep Locality**: Centralized request extraction logic for consistent security signals across your entire stack.

---

## 📦 Installation

```bash
go get gitlab.com/argossecops/argos-go@v1.0.2
```

---

## 🚀 Quick Start

### 1. Basic Ingestion
The simplest way to start monitoring events.

```go
package main

import (
	"gitlab.com/argossecops/argos-go/argos"
    "log"
)

func main() {
	// Initialize with auto-detection and background flushing
	client, _ := argos.NewClient("your-api-key", 
        argos.WithFlushInterval(5 * time.Second),
    )
    _ = client.Initialize() // Auto-detects environment ID
	defer client.Close()

	client.Ingest(map[string]interface{}{
		"event_type": "login",
		"user_id":    "user_123",
	}, nil)
}
```

### 2. Using Middleware (The Recommended Way)
Drop argos into your favorite web framework and get instant protection.

#### Gin Example
```go
import (
    "gitlab.com/argossecops/argos-go/argos"
    "gitlab.com/argossecops/argos-go/middleware"
    "gitlab.com/argossecops/argos-go/argos/models"
)

func main() {
    client, _ := argos.NewClient("your-api-key")
    
    r := gin.Default()
    r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{
        Mode: "sync", // "sync" to block threats instantly, "async" for passive monitoring
    }))

    r.GET("/protected", func(c *gin.Context) {
        if val, exists := c.Get("argos_event"); exists {
            event := val.(*models.Event)
            log.Printf("Verdict: %s", event.Signal)
        }
        c.String(200, "Secure!")
    })
}
```

---

## 🛠️ Middleware Support

| Framework | Middleware Function |
|-----------|---------------------|
| **Gin** | `middleware.Gin(client, config)` |
| **Echo** | `middleware.Echo(client, config)` |
| **Fiber** | `middleware.Fiber(client, config)` |
| **Chi** | `middleware.Chi(client, config)` |
| **Net/HTTP** | `middleware.HTTP(client, config)` |

---

## ⚙️ Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `WithFlushInterval(d)` | `0` (off) | Interval for automatic background event flushing. |
| `WithEnvironmentID(id)`| Auto | Set your environment ID manually. |
| `WithTimeout(d)` | `30s` | Request timeout for API calls. |
| `WithMaxRetries(n)` | `3` | Number of retries with exponential backoff. |
| `WithQueueSize(n)` | `1000` | Max events to buffer before dropping oldest. |
| `WithAutoBlock(bool)` | `false` | Automatically block IPs that return a BLOCK verdict. |

---

## 🎮 Demo: Example server

A complete Gin-based example lives in [`example/main.go`](example/main.go) showing all middleware features.

### Run it

```bash
cd example
ARGOS_API_KEY=your_key go run main.go
```

The server listens on `http://localhost:8080`. Try:

```bash
# Allowed
curl http://localhost:8080/protected

# Blocked — XSS payload
curl -X POST http://localhost:8080/api/echo \
  -H "Content-Type: application/json" \
  -d '{"text": "<script>alert(\"xss\")</script>"}'
# → HTTP 403 with X-Argos-Verdict: BLOCK

# OpenAPI spec validator status
curl http://localhost:8080/api/argos/spec-status

# Manually run a spec validation
curl -X POST http://localhost:8080/api/argos/validate \
  -H "content-type: application/json" \
  -d '{"method":"POST","path":"/api/todos","body":"{\"text\":\"hi\"}"}'
```

### 🧠 OpenAPI Spec Validation

The SDK fetches your OpenAPI document from `/api/v1/spec` on startup and
caches it for 1 hour. Every outbound `Ingest()` call is validated locally
against the spec using `kin-openapi`; the result is attached to the event's
metadata under `sdk_validation`.

Violation taxonomy (matches all other Argos SDKs):

| `type` | Severity | When |
|---|---|---|
| `UNKNOWN_ROUTE` | 80 | No path in the spec matches `method + path` |
| `MISSING_PARAM` | 60 | Required parameter missing |
| `INVALID_BODY` | 50 | Body fails JSON schema |
| `TYPE_MISMATCH` | 30 | Path/query param type check fails |

Validation **never blocks** ingestion — any error during fetch/parse/validate
is logged and the event is sent unmodified.

---

## 🤝 Contributing

We welcome contributions! Please see our [CONTRIBUTORS.md](./CONTRIBUTORS.md) for our coding philosophy and standards.

To run the test suite:
```bash
go test ./...
./tests/test_middlewares.sh
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

*Copyright © 2026 Tachyonix Security. All rights reserved.*