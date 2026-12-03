# Architecture

The Go SDK follows the same hexagonal shape as the other Argos SDKs:

```
argos/Client                 public facade + functional options
        │
        ├── composition/Client         wiring, lifecycle, bootstrap
        ├── application/usecases       ingest, batch, queue, access, block, detect…
        ├── application/services       spec cache, response interpretation
        ├── domain/                    pure models, validation, retry math, breaker, cache
        ├── ports/outbound             Transport, SpecSource, Clock, Diagnostics
        ├── adapters/http              net/http transport + spec source
        └── middleware/                Gin, Echo, Fiber, Chi, net/http
```

## Ingest path

1. `events.NormalizeMetadata` fills `env_id`, `client_ip`, `externalID`, and
   `userAgent`.
2. `validation.ValidateMetadata` checks required fields, IP/UUID/RFC3339
   formats, and length limits.
3. An environment id is mandatory; otherwise the call returns
   `ArgosValidationError` before the network.
4. `events.NormalizeEventPayload` converts a flat event or an existing v2
   event into the parser's exact shape (`schema_version`, `event.type`,
   `event.method`, `event.path`, `event.timestamp`, `actor.ip`, `data`).
   `event.type` and `actor.ip` cannot be defaulted and produce a named error.
5. Cached OpenAPI validation runs (advisory) and is attached as
   `metadata.sdk_validation`.
6. `HTTPTransport` sends `POST /api/v1/ingest` with `X-API-Key` and
   `X-Environment-ID`. It never sets `Authorization`.
7. `ResponseInterpreter` treats 2xx and `403` as verdicts; other statuses map
   to typed errors.

## Threading model

- One `Client` is safe for concurrent use. The env id is guarded by an
  `RWMutex`; the queue by a mutex; the cache by an `RWMutex`.
- The queue worker is a goroutine with a ticker. `Close` stops it, waits for
  the current flush, then drains the queue. `Close` is idempotent.
- Spec loading and environment detection start as background goroutines in
  `NewClient`; construction performs no I/O.
- Auto-block launches one goroutine per BLOCK verdict. See `limits.md`.
- The flush is serialized by a `flushMu` so the worker and `Close` cannot send
  the same events twice.

## Queue semantics

- Bounded by `QueueSize`; overflow drops the oldest event.
- Flush drains the queue and sends chunks of at most `BatchSize`; a single
  event uses `/ingest`, larger chunks use `/ingest/batch`.
- On error, the unsent chunk and everything after it are re-queued (bounded),
  and the error is returned. The worker retries on the next tick.
- Delivery is at-most-once: a process crash loses in-memory events.

## Cache

`caching.BlocklistCache` is a process-local map with an injectable `Clock`,
per-entry expiry, and O(1) reads. `BlockIP` writes the cache immediately;
`Unblock` clears it (the entry id does not reveal the key). Access checks read
the cache before the network and fail open on transport/API errors.

## Circuit breaker and retry

- `Resilience.CircuitBreaker` counts consecutive 5xx/network failures; opens
  at `Threshold`, half-opens after `Timeout`, resets on success.
- `RetryCalculator` implements none/linear/exponential with a cap and optional
  jitter. The transport retries 5xx and network errors up to `MaxRetries`;
  4xx and 429 are not retried (`Retry-After` is surfaced).

## Failure policy

Availability-first: a broken Argos backend must not take the host service
down. Ingest surfaces typed errors; blocklist checks fail open; middleware
logs and proceeds; spec validation is advisory. Fail-closed behaviour, if
required, belongs in the application/middleware layer.
