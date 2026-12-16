# Argos Security SDK for Go

[![CI](https://github.com/Argos-Security/argus-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Argos-Security/argus-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Argos sends security events to the Argos ingestion service, returns the
service's verdict (`ALLOW` / `BLOCK`), exposes blocklist lookups, and ships
middleware for Gin, Echo, Fiber, Chi, and `net/http`.

Risk scoring is server-side. The SDK normalises the request into the v2 event
shape required by the ingestion parser, transports it, and surfaces
`verdict`, `anomaly_score`, and `reason`.

> Published: tagged releases are served by the Go module proxy —
> `go get github.com/Argos-Security/argus-go@v1.1.0` resolves without
> `GOPRIVATE` (see <https://pkg.go.dev/github.com/Argos-Security/argus-go>).

---

## Install

```bash
# Go 1.25 or newer (kin-openapi v0.138 requires it)
go get github.com/Argos-Security/argus-go@v1.1.0
```

From a checkout:

```bash
git clone https://github.com/Argos-Security/argus-go
cd argus-go
go build ./...
```

Module path: `github.com/Argos-Security/argus-go`. The previous
`gitlab.com/argossecops/argus-go` path did not match the hosting remote and was
corrected in v1.1.0.

---

## Quick start (run against the local fake gateway)

```go
package main

import (
    "fmt"
    "log"
    "os"

    "github.com/Argos-Security/argus-go/argos"
)

func main() {
    client, err := argos.NewClient(
        os.Getenv("ARGOS_API_KEY"),
        argos.WithBaseURL(os.Getenv("ARGOS_BASE_URL")),
        argos.WithEnvironmentID(os.Getenv("ARGOS_ENVIRONMENT_ID")),
        argos.WithFlushInterval(0),
    )
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()

    allowed, err := client.Ingest(map[string]interface{}{
        "event_type": "login",
        "user_id":    "user123",
        "client_ip":  "203.0.113.7",
        "status":     "success",
    }, nil)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("allowed event: id=%s verdict=%s score=%.2f\n",
        allowed.ID, allowed.GetVerdict(), allowed.AnomalyScore)

    blocked, err := client.Ingest(map[string]interface{}{
        "event_type": "http_request",
        "method":     "POST",
        "path":       "/comments",
        "user_id":    "user123",
        "client_ip":  "203.0.113.7",
        "data":       map[string]interface{}{"body": "<script>alert(1)</script>"},
    }, nil)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("malicious event: id=%s verdict=%s reason=%s\n",
        blocked.ID, blocked.GetVerdict(), blocked.Decision.Reason)
}
```

Actual output with `test-apps/fake-argos` on this machine:

```
allowed event: id=evt_allowed verdict=ALLOW score=0.02
malicious event: id=evt_blocked verdict=BLOCK reason=xss payload
```

Run it yourself:

```bash
go build -o /tmp/fake-argos ./test-apps/fake-argos && /tmp/fake-argos &
ARGOS_API_KEY=test-key \
ARGOS_ENVIRONMENT_ID=11111111-1111-1111-1111-111111111111 \
ARGOS_BASE_URL=http://127.0.0.1:19090 \
go run ./example/quickstart
```

### v2 normalisation

`Ingest` accepts the flat shape above or an already-v2 event. Flat fields map
to `schema_version: 2`, `event.type/method/path/timestamp`,
`actor.ip/user_id/ua`, and `data`. Defaults are `method="POST"`, `path="/"`,
`timestamp=now(RFC3339)`, `user_id="anonymous"`. `event.type` and `actor.ip`
are mandatory and produce a client-side `ArgosValidationError` naming the
field. The transport sends `X-API-Key` and `X-Environment-ID`; it never uses
`Authorization`. An environment id is required before ingestion.

---

## Middleware

```go
client, _ := argos.NewClient("api-key", argos.WithEnvironmentID("env-id"))
r := gin.New()
r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{Mode: "sync"}))
```

| Framework | Constructor | Proof |
|---|---|---|
| Gin | `middleware.Gin(client, config)` | `middleware/middleware_test.go::TestGinMiddleware` |
| Echo | `middleware.Echo(client, config)` | `middleware/middleware_test.go::TestEchoMiddleware` |
| Fiber | `middleware.Fiber(client, config)` | `middleware/middleware_test.go::TestFiberMiddleware` |
| Chi | `middleware.Chi(client, config)` | `middleware/middleware_test.go::TestChiMiddleware` |
| net/http | `middleware.HTTP(client, config)` | `middleware/middleware_test.go::TestHTTPMiddleware` |

`Mode: "sync"` blocks the request with `403` and `X-Argos-Verdict: BLOCK` on a
block verdict. `Mode: "async"` queues locally and sets
`X-Argos-Verdict: allow` / `X-Argos-Reason: async_pending`.

All adapters call the blocklist check before ingesting. That lookup is cached
per IP/user for `BlockCacheTTL`; the first request for a new key does hit the
network. Async mode removes the ingest round-trip, not the (possibly cached)
blocklist lookup.

---

## Capability evidence

| Capability | Implementation | Proof |
|---|---|---|
| v2 event contract, flat→v2 | `argos/domain/events/normalizer.go` | `argos/domain/events/normalizer_test.go` |
| End-to-end contract + headers | `argos/client.go`, `argos/adapters/http/transport.go` | `argos/client_contract_test.go::TestContract_*` |
| Strict parser rejects malformed events | test server mirroring `CONTRACT.md` | `argos/client_contract_test.go::parseV2` |
| BLOCK (HTTP 403) surfaced as a verdict | `argos/application/services/response_interpreter.go` | `argos/client_contract_test.go::TestContract_BlockResponseSurfaced` |
| Client-side rejection of missing type/IP | `NormalizeEventPayload` | `argos/client_contract_test.go::TestContract_MissingTypeRejectedClientSide`, `...MissingIP...` |
| Background ingestion + batching | `argos/application/usecases/event_queue.go` | `argos/composition/client_test.go::TestComposition_QueueChunksByBatchSize` |
| Clean shutdown flushes | `EventQueueUseCase.Stop` | `argos/composition/client_test.go::TestComposition_CloseFlushesAndIsIdempotent` |
| Queue retry on flush failure | `EventQueueUseCase.requeue` | `argos/composition/client_test.go::TestComposition_QueueRetriesFailedFlush` |
| Non-blocking construction | `argos/composition/client.go` | `argos/client_contract_test.go::TestContract_ConstructionDoesNotBlockOnSlowGateway` |
| TTL cache, sub-ms hits | `argos/domain/caching/blocklist_cache.go` | `argos/domain/caching/blocklist_cache_test.go`, `bench_test.go` |
| Block/unblock + immediate cache | `argos/application/usecases/block_entity.go` | `argos/composition/client_test.go::TestComposition_BlockUpdatesCacheAndUnblockClears` |
| Access checks + cache | `argos/application/usecases/check_access.go` | `argos/composition/client_test.go::TestComposition_CacheServesRepeatedChecks` |
| Auto-block on BLOCK | `argos/application/usecases/ingest_event.go` | `argos/composition/client_test.go::TestComposition_AutoBlockUpdatesCache` |
| Circuit breaker | `argos/domain/resilience/circuit_breaker.go` | `argos/domain/resilience/resilience_test.go`, `argos/adapters/http/transport_test.go::TestTransportBreakerStopsRequests` |
| Retry with backoff | `argos/domain/resilience/retry.go`, transport | `resilience_test.go`, `transport_test.go::TestTransportRetries5xxThenSucceeds` |
| Client-IP extraction + trusted proxies | `argos/middleware_utils.go` | `argos/middleware_utils_test.go` |
| OpenAPI validation taxonomy | `argos/domain/validation/openapi_validator.go` | `argos/domain/validation/openapi_validator_test.go` |
| Spec cache / async refresh | `argos/application/services/spec_validation_service.go` | `argos/application/services/spec_validation_service_test.go` |
| Metadata validation | `argos/domain/validation/metadata_validator.go` | `argos/domain/validation/metadata_validator_test.go` |
| Five framework adapters | `middleware/*.go` | `middleware/middleware_test.go` |
| Go 1.25+ compatibility | `go.mod` | CI matrix (1.25, 1.26, 1.27) |

---

## Configuration

```go
client, err := argos.NewClient(
    "api-key",
    argos.WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
    argos.WithBaseURL("https://api.argossecops.com"),
    argos.WithTimeout(30*time.Second),
    argos.WithMaxRetries(3),
    argos.WithFlushInterval(5*time.Second), // 0 disables the worker
    argos.WithBatchSize(50),
    argos.WithQueueSize(1000),
    argos.WithAutoBlock(true, time.Hour),
    argos.WithTrustedProxies([]string{"10.0.0.0/8"}),
    argos.WithBlockCacheTTL(60*time.Second),
    argos.WithSpecCacheTTL(time.Hour),
)
```

| Option | Default | Behaviour |
|---|---|---|
| `WithBaseURL` | `https://api.argossecops.com` | Gateway base URL. |
| `WithEnvironmentID` | auto-detected in background | Required for ingest; sent as `X-Environment-ID`. |
| `WithTimeout` | `30s` | Per-request timeout. |
| `WithMaxRetries` | `3` | Retries for 5xx/network errors only. |
| `WithFlushInterval` | `5s` | `0` disables the background worker; `Close` still flushes. |
| `WithBatchSize` | `50` | Max events per batch flush. |
| `WithQueueSize` | `1000` | Overflow drops the oldest event. |
| `WithAutoBlock` | `false` | Post an IP block on a BLOCK verdict, optional TTL. |
| `WithTrustedProxies` | none | Trust `X-Forwarded-For`/`X-Real-IP` only from these CIDRs. |
| `WithBlockCacheTTL` | `60s` | Process-local blocklist cache TTL. |
| `WithSpecCacheTTL` | `1h` | OpenAPI document cache TTL. |
| `WithDiagnostics` | stdlib `log` | Swap in a structured logger. |

`Initialize()` performs environment detection synchronously if you want to
force it. `NewClient` otherwise starts detection and spec loading in background
goroutines.

---

## OpenAPI validation

`/api/v1/spec` is fetched in the background and cached for `SpecCacheTTL`.
Ingest attaches `metadata.sdk_validation`. Validation is advisory and
non-blocking; stale specs refresh in a background goroutine.

| `type` | Severity | When |
|---|---|---|
| `UNKNOWN_ROUTE` | 80 | No path/method match |
| `MISSING_PARAM` | 60 | Required parameter missing |
| `INVALID_BODY` | 50 | Body fails schema / required property |
| `TYPE_MISMATCH` | 30 | Path/query type mismatch (advisory) |

`Valid` is false only for severity ≥ 50.

---

## Development

```bash
go vet ./...
go test ./...
go test -race ./...
go test -run '^$' -bench . -benchmem ./argos ./argos/composition \
  ./argos/domain/caching ./argos/domain/events
```

Integration (local fake gateway, no credentials):

```bash
go build -o /tmp/fake-argos ./test-apps/fake-argos && /tmp/fake-argos &
(cd test-apps/gin && go build -o /tmp/app .)
PORT=18001 ARGOS_API_KEY=test-key \
ARGOS_ENVIRONMENT_ID=11111111-1111-1111-1111-111111111111 \
ARGOS_BASE_URL=http://127.0.0.1:19090 /tmp/app &
bash test-apps/_scripts/smoke.sh 18001 go/gin
bash test-apps/_scripts/block-fresh.sh 18001 go/gin
bash test-apps/_scripts/spec-probe.sh /tmp/app.log go/gin
```

---

## Release

Tags are the release trigger; a PR can never publish.

```bash
# 1. update CHANGELOG.md and the version references
# 2. commit and tag
git commit -am "chore(release): v1.1.0"
git tag v1.1.0

# 3. push main and the tag. The Release workflow re-runs vet/tests,
#    then creates a GitHub Release for the tag.
git push origin main
git push origin v1.1.0
```

There is no registry publish step: Go modules are consumed by tag.

---

## Limits and honest gaps

See [`docs/limits.md`](docs/limits.md). Highlights:

- ML scoring is server-side; there is no local model.
- Access checks fail open on errors/open breaker.
- Queue is in-memory, at-most-once, drops oldest on overflow.
- The integration suite uses a strict local fake, not a live ingestion
  container.
- Middleware `sync` mode adds a network round-trip; `async` still performs a
  cached blocklist check.
- Fiber uses `c.IP()` and does not trust `X-Forwarded-For` directly.

Numbers: [`docs/benchmarks.md`](docs/benchmarks.md). Architecture:
[`docs/architecture.md`](docs/architecture.md). Verification:
[`docs/verification.md`](docs/verification.md).

---

## License

MIT. See [LICENSE](LICENSE). Copyright (C) 2026 Argos-Security <contact@argossecops.com>.
