# Limits and honest gaps

If a README claim is not true under a condition listed here, this file wins.

## Ingestion

- **No local ML.** Scoring is server-side; the SDK transports the event and
  surfaces `verdict`, `anomaly_score`, `reason`.
- **Environment id is required.** It is auto-detected in a background
  goroutine. If ingestion happens before detection (and no id was configured),
  the call returns `ArgosValidationError`.
- **`event.type` and `actor.ip` are mandatory.** Flat events get
  `method="POST"`, `path="/"`, and a timestamp, but the SDK cannot invent a
  type or IP. Both produce a named client-side error.
- **Unknown flat fields are dropped.** Mapped: `event_type/type`, `method`,
  `path`, `user_id`, `ip_address/client_ip/ip`, `user_agent`, `data`,
  `performance`. Put extensions under `data`.
- **Queue is in-memory and at-most-once.** Failed flushes re-queue, but a crash
  loses events. `Close` is best-effort, not durable.
- **Overflow is silent.** The oldest event is dropped; no callback or error.
- **One goroutine per auto-block.** Sustained BLOCK verdicts create many
  goroutines. Use an external block pipeline at high rates.
- **Batch response** expects `event_ids`; other shapes yield zero events.

## Blocklist and cache

- **Process-local.** No sharing across processes/replicas; remote changes
  appear after `BlockCacheTTL`.
- **Unbounded map.** Expired entries are removed on read, but keys that are
  never read again stay until the process exits. There is no max-entry bound
  or background eviction (unlike the Python SDK's bounded cache).
- **Checks fail open.** Transport/API errors and an open breaker return
  `(false, "", nil)`.
- **`Unblock` clears the whole cache**, causing a burst of lookups.

## Resilience

- **Retries cover 5xx and network errors.** 4xx is not retried. 429 is returned
  as `ArgosRateLimitError` with `RetryAfter`; the caller decides whether to
  sleep.
- **Backoff sleeps block the goroutine.**
- **Breaker is per client instance** and counts only 5xx/network failures.
- **No panic recovery** around middleware or background goroutines; a panic in
  a user-supplied transport will crash the process.

## Middleware

- **Fail-open.** Errors during blocklist/ingest are ignored and the request
  proceeds. Validation errors (e.g. an unparseable client IP) are logged.
- **`sync` adds the ingest round-trip.** `async` queues but still calls the
  blocklist check; cache misses hit the network.
- **Body handling** reads the entire body into memory and restores it for
  `net/http`-based adapters. Fiber reads `c.Body()` without consuming. Very
  large uploads double memory.
- **Fiber** uses Fiber's `c.IP()`; it does not read `X-Forwarded-For` itself.
  Configure Fiber's proxy trust if behind a proxy.
- **Gin/Echo/Chi/net/http** honour `TrustedProxies` only for the direct peer;
  without it, forwarded headers are ignored (anti-spoofing).
- Middleware does not implement auth, rate limiting, or WAF behaviour.
- `IncludeHeaders` is honoured by Fiber; the shared payload builder still
  includes a headers map for the other adapters.

## OpenAPI validation

- **Advisory.** Never blocks or rewrites ingestion.
- **Severity threshold.** `Valid` is false only for severity ≥ 50.
  `TYPE_MISMATCH` (30) is reported but valid.
- **Background refresh.** If `/api/v1/spec` is down, events are sent without
  `sdk_validation`; refresh is throttled when no spec has loaded.
- **kin-openapi** validates the request against the local document. Gateway
  rewrites and server-generated routes are invisible.
- Parsing a large spec costs CPU and memory at load; there is no size cap.

## Security and packaging

- **No secrets in the working tree.** Test apps and examples read
  `ARGOS_API_KEY`, `ARGOS_BASE_URL`, `ARGOS_ENVIRONMENT_ID` from the
  environment. Earlier revisions contained hard-coded demo keys; they were
  removed in 1.1.0. This rewrite does not erase Git history — rotate any key
  that was real.
- **Private module.** Not on a public proxy. Consumers need repository access,
  `GOPRIVATE`, and possibly a `replace`/mirror.
- **Module path changed** from `gitlab.com/argossecops/argus-go` to
  `github.com/Argos-Security/argus-go`. Downstream imports must be updated.
- **No signed releases or SBOM.**
- Standard `net/http` TLS verification only; no certificate pinning.

## Performance

- Single-threaded micro-benchmarks only; see `benchmarks.md`.
- ~34 allocations and ~3 KB per ingest. High-throughput pipelines may want to
  batch and/or reduce payload copying.
- `BenchmarkQueueEnqueue` includes growing a large slice; it is not a pure
  enqueue cost.
