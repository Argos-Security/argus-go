# 🛡️ argos SDK for Go

[![Go Reference](https://pkg.go.dev/badge/gitlab.com/argossecops/argus-go.svg)](https://pkg.go.dev/gitlab.com/argossecops/argus-go)
[![Go Report Card](https://goreportcard.com/badge/gitlab.com/argossecops/argus-go)](https://goreportcard.com/report/gitlab.com/argossecops/argus-go)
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
go get gitlab.com/argossecops/argus-go@v1.0.0
```
```

---

## 🚀 Quick Start

### 1. Basic Ingestion
The simplest way to start monitoring events.

```go
package main

import (
	"gitlab.com/argossecops/argus-go/argos"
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
    "gitlab.com/argossecops/argus-go/argos"
    "gitlab.com/argossecops/argus-go/middleware"
    "gitlab.com/argossecops/argus-go/argos/models"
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