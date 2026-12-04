# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, standard input and targets.
- `internal/httpx` is the HTTP client and records per-request elapsed time.
- `internal/payload` builds boolean, error, time and union payloads across quote contexts.
- `internal/signature` holds the database error-message signatures.
- `internal/detect` measures response similarity for boolean inference.
- `internal/scan` drives per-parameter error, boolean, time and union testing.
- `internal/output` renders human-readable and JSON findings.

Add a database error signature in `internal/signature` with a pattern drawn from the
engine's own documentation, and cover it with a test.

## Scope

seep is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.
