# go-spiffe

The reference harness. It is its own Go module, so the go-spiffe version it is
built with is independent of the suite's own dependencies.

## Run conformance tests

```bash
eval "$(sdks/go-spiffe/build.sh)"          # version pinned in go.mod
eval "$(sdks/go-spiffe/build.sh v2.6.0)"   # any other go-spiffe version
go run ./cmd/suite run --cmd "$cmd"
```
