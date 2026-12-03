# Benchmarks

Measured on the machine used to build this release:

| | |
|---|---|
| CPU | AMD Ryzen 7 7435HS (16 threads) |
| Kernel | Linux 7.3.6-zen1-1-zen x86_64 |
| Go | 1.27.4 |

Reproduce:

```bash
go test -run '^$' -bench . -benchmem -count=3 \
  ./argos ./argos/composition ./argos/domain/caching ./argos/domain/events
```

## Results (median of 3 runs)

| Benchmark | ns/op | allocs/op | Notes |
|---|---:|---:|---|
| `BenchmarkCacheGetHit` | 51 ns | 0 | RLock + map read + clock. |
| `BenchmarkCacheGetMiss` | 5.3 ns | 0 | Missing key, no clock write. |
| `BenchmarkNormalizeFlatEvent` | 1.05 µs | 15 | Flat → v2 map construction. |
| `BenchmarkQueueEnqueue` | 3.0 µs | 22 | Includes growing 1M-entry slice. |
| `BenchmarkIngestStubTransport` | 4.08 µs | 34 | Full SDK path, no socket. |
| `BenchmarkIngestLoopbackHTTP` | 134–150 µs | 224 | `net/http` + loopback server, 0 retries. |

Raw samples:

```
BenchmarkCacheGetHit-16            51.55 ns/op       0 B/op       0 allocs/op
BenchmarkCacheGetMiss-16            5.27 ns/op       0 B/op       0 allocs/op
BenchmarkNormalizeFlatEvent-16     1045 ns/op     1192 B/op      15 allocs/op
BenchmarkQueueEnqueue-16           3016 ns/op     3412 B/op      22 allocs/op
BenchmarkIngestStubTransport-16    4084 ns/op     3115 B/op      34 allocs/op
BenchmarkIngestLoopbackHTTP-16   134132 ns/op    16879 B/op     224 allocs/op
BenchmarkIngestLoopbackHTTP-16   149748 ns/op    16883 B/op     224 allocs/op
BenchmarkIngestLoopbackHTTP-16   143247 ns/op    16949 B/op     224 allocs/op
```

## What the claims mean

- **“Sub-millisecond cache hits”**: true at ~51 ns, four orders of magnitude
  under 1 ms.
- **“Zero impact on request latency” / “zero-latency ingestion”**: shorthand,
  not literal. `QueueEvent` takes ~3 µs in this benchmark and does no I/O.
  Async middleware still performs a blocklist check on cache misses, and sync
  mode performs the full ingest round-trip.
- **Client latency**: ~140 µs over loopback, dominated by `net/http` and JSON
  marshalling, not by SDK business logic. Wide-area RTT and server-side ML
  dominate real deployments.
- **Allocations**: ingestion allocates ~34 times and 3 KB per event. This is
  acceptable for request middleware but relevant for very high-throughput
  pipelines; reducing it would require pooling and a streaming encoder.

## Caveats

- Single-threaded micro-benchmarks, no p99 or concurrency claims.
- `BenchmarkQueueEnqueue` grows a 1M-slot slice during the run; its number
  includes amortized slice growth.
- Loopback figures vary by ±15% with CPU frequency scaling and background load.
- The benchmark server uses the strict test parser, so payloads are realistic
  but the backend's own processing time is not included.
