# Go test apps

Each subdirectory is a self-contained Go module that imports the local Argos
SDK via a `replace` directive in `go.mod`. To run any of them:

```bash
cd <framework>
go run .
```

The server boots on the port hardcoded in `main.go` (each app uses a different
port to allow running them in parallel).
