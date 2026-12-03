# Changelog

All notable changes to this project are documented here. Semantic versioning.

## [1.1.0] - 2026-12-03

### Fixed

- **Ingestion contract.** `Ingest` and `IngestBatch` now normalise flat events
  (`event_type`, `user_id`, ...) into the v2 payload required by the ingestion
  parser (`schema_version`, `event.type/method/path`, `actor.ip`, `data`).
  Missing `event.type` or `actor.ip` returns a client-side validation error
  naming the field. Previously the flat object was sent as-is and rejected with
  `event.type is required`.
- **Environment header.** Ingestion now fails before the request when no
  environment id is known, instead of silently omitting `X-Environment-ID`.
- **Response reason.** `reason` and `anomaly_score` are no longer folded into a
  synthetic string; `Decision.Reason` stays the server's reason and
  `Event.AnomalyScore` is populated.
- **Block detection** in all middleware uses `Event.IsBlocked()` instead of
  exact uppercase comparisons.
- **Proxy spoofing.** `ExtractClientIP` only trusts `X-Forwarded-For` /
  `X-Real-IP` when the direct peer is in `TrustedProxies`; previously it
  trusted the header unconditionally when present.
- **Fiber** no longer trusts `X-Forwarded-For` directly and honours
  `IncludeHeaders`.
- **`net/http` middleware** builds JSON error bodies with `encoding/json`
  instead of string concatenation.
- **Queue flush** honours `BatchSize`, re-queues failed chunks, and `Close`
  flushes pending events. `Close` is idempotent.
- **Spec `PathCount`** no longer panics when no spec is loaded.
- **Spec refresh** no longer blocks ingestion; it runs in one background
  goroutine and throttles retries.
- **OpenAPI taxonomy** now emits `MISSING_PARAM` (60), `INVALID_BODY` (50),
  `TYPE_MISMATCH` (30), and only severity ≥ 50 invalidates, matching the
  documented table and the Python SDK.
- **Secrets removed** from test apps, examples, and manual scripts; they read
  environment variables. Rotate any key that was ever real.
- **Build fixed.** Manual programs under `tests/` are build-ignored, so
  `go build ./...` and `go test ./...` no longer fail with redeclared `main`.
- **Module path** corrected from `gitlab.com/argossecops/argus-go` (not the
  hosting remote) to `github.com/Argos-Security/argus-go`.

### Added

- `WithQueueSize`, `WithBatchSize`, `WithBlockCacheTTL`, `WithSpecCacheTTL`,
  and `WithDiagnostics` options.
- Injectable clock for the blocklist cache.
- Deterministic `test-apps/fake-argos` gateway for integration tests.
- `example/quickstart`.
- 56 test functions covering contract, normalization, queue, cache, retry,
  breaker, spec validation, IP extraction, and five framework adapters.
- Benchmarks and `docs/architecture.md`, `docs/verification.md`,
  `docs/benchmarks.md`, `docs/limits.md`.
- CI matrix (Go 1.25–1.27), vet/gofmt, race detector, deterministic integration.
  Release workflow is tag-only.

## [1.0.2] - Prior

- Initial public module: hexagonal architecture, middleware, spec validation.

[1.1.0]: https://github.com/Argos-Security/argus-go/compare/v1.0.2...v1.1.0
