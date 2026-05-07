# Contributing to argos-go

Thank you for your interest in contributing to the argos Go SDK! This document outlines our philosophy, coding standards, and how we work together to build the most resilient security SDK.

## Our Philosophy

### 1. High Locality
We believe that logic should be co-located with the data it operates on. This is why we centralized our middleware extraction logic into `argos/middleware_utils.go` while keeping the framework-specific boilerplate minimal. When adding new features, ask yourself: "Is this logic in the right place, or am I duplicating it across frameworks?"

### 2. High Leverage
We strive to build features that provide maximum value to the developer with minimum integration effort. Auto-flushing (`WithFlushInterval`) and environment auto-detection (`Initialize()`) are prime examples. The user should be able to get a production-grade setup with just a few lines of code.

### 3. Resilience First
Security SDKs must not be the cause of application failure. We use:
- **Circuit Breakers**: To stop making requests when the backend is struggling.
- **Exponential Backoff**: To handle transient network issues without overwhelming the service.
- **Offline Queuing**: To ensure security events are eventually delivered even during downtime.

### 4. SDK Parity
We aim for consistency across our Python, TypeScript, and Go SDKs. While we respect Go's idioms (like goroutines and channels), the core concepts, metadata structures, and configuration options should be recognizable across all platforms.

## Coding Standards

### Thread Safety
The argos client is designed to be used concurrently. Always use `sync.Mutex` or `sync.RWMutex` when accessing shared state (like the event queue or configuration).

### No Placeholders
We don't use "TODO" or placeholder logic in production code. If a feature isn't ready, it stays in a feature branch.

### Testing
All new features must include:
- **Unit Tests**: For core logic in `argos/`.
- **Integration Tests**: In the `tests/` directory to verify middleware compatibility.
- **Documentation**: Updates to `README.md` and inline comments.

## Development Workflow

1.  **Fork and Branch**: Create a feature branch from `main`.
2.  **Run Tests**: Ensure all tests pass before submitting a PR.
    ```bash
    go test ./...
    ./tests/test_middlewares.sh
    ```
3.  **Lint**: We follow standard Go formatting. Run `go fmt ./...`.
4.  **PR Review**: All changes require at least one review from the core team.

## Getting Help
If you have questions, feel free to open an issue or reach out to the team at security@argos-sdk.io.

---
*Built with ❤️ by the Tachyonix Security Team.*
