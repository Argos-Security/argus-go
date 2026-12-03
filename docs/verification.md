# Verification

Everything below was run on this machine before committing.

## Commands

```bash
go vet ./...
go build ./...
go test ./...
go test -race ./...
go test -run '^$' -bench . -benchmem ./argos ./argos/composition \
  ./argos/domain/caching ./argos/domain/events
```

Module go directive: `go 1.25` (minimum, because `kin-openapi v0.138` requires
it). Local toolchain: Go 1.27.4. CI matrix: 1.25, 1.26, 1.27.

## Results

- `go vet`: clean.
- `go build ./...`: clean.
- `go test ./...`: all packages pass (56 test functions; table-driven subtests
  add more cases).
- `go test -race ./...`: all packages pass.
- `gofmt -l`: no files.
- Integration against `test-apps/fake-argos` plus real framework servers:
  - Gin, Echo, Fiber, Chi, net/http: `/`, `/api/todos`, POST all 200; XSS POST
    403 with `X-Argos-Verdict: BLOCK`; OpenAPI spec loaded (2 paths).

Observed integration output:

```
[go/gin]     /=✓ 200  /api/todos=✓ 200  POST=✓ 200
[go/gin]     BLOCK=✓ status=403 verdict='BLOCK'
[go/echo]    /=✓ 200  /api/todos=✓ 200  POST=✓ 200
[go/echo]    BLOCK=✓ status=403 verdict='BLOCK'
[go/fiber]   /=✓ 200  /api/todos=✓ 200  POST=✓ 200
[go/fiber]   BLOCK=✓ status=403 verdict='BLOCK'
[go/chi]     /=✓ 200  /api/todos=✓ 200  POST=✓ 200
[go/chi]     BLOCK=✓ status=403 verdict='BLOCK'
[go/nethttp] /=✓ 200  /api/todos=✓ 200  POST=✓ 200
[go/nethttp] BLOCK=✓ status=403 verdict='BLOCK'
```

Quick start output:

```
allowed event: id=evt_allowed verdict=ALLOW score=0.02
malicious event: id=evt_blocked verdict=BLOCK reason=xss payload
```

## Contract verification (from `../CONTRACT.md`)

The strict test server in `argos/client_contract_test.go` enforces the real
parser's required fields: `schema_version == 2`, `event.type`, `event.method`,
`event.path`, `event.timestamp`, `actor.ip`, object `data`, and
`metadata.env_id`. It rejects requests missing `X-API-Key` or
`X-Environment-ID` and rejects any `Authorization` header.

| Requirement | Test |
|---|---|
| Flat README event normalised and accepted | `TestContract_FlatEventNormalizedHeadersAndAllow` |
| Both headers present, no Authorization | same test (server fails the request otherwise) |
| Missing `event.type` rejected locally | `TestContract_MissingTypeRejectedClientSide` |
| Missing `actor.ip` rejected locally | `TestContract_MissingIPRejectedClientSide` |
| 403 `verdict: BLOCK` surfaced | `TestContract_BlockResponseSurfaced` |
| Batch uses v2 | `TestContract_BatchUsesV2` |
| Construction does not block | `TestContract_ConstructionDoesNotBlockOnSlowGateway` |
| Queue chunking / shutdown / retry | `argos/composition/client_test.go` |
| Cache hit/expiry/clear | `argos/domain/caching/blocklist_cache_test.go` |
| Retry/breaker math and transport behaviour | `argos/domain/resilience/*_test.go`, `argos/adapters/http/transport_test.go` |
| Five framework adapters | `middleware/middleware_test.go` |
| Spec taxonomy | `argos/domain/validation/openapi_validator_test.go` |

## Not verified here

- No production Argos backend call: no API key and no guaranteed reachability.
- The ingestion service itself was not started; the strict test server and fake
  gateway are transcriptions of `CONTRACT.md`.
- GitHub Actions workflows were reviewed and the equivalent commands run
  locally, but not executed on GitHub (read-only access; private repo).
- No load or soak test; see `benchmarks.md`.
- No fuzzing of the normaliser (candidates: arbitrary nested maps, huge
  strings).
