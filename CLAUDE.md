# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

SPIFFE Conformance Test Suite — a black-box test suite for validating SPIFFE Workload API SDK implementations. The suite acts as a mock Workload API server, spawns an SDK under test as a subprocess, and validates correct SDK behavior by observing how it uses issued SVIDs.

Module: `github.com/arndt-s/spiffe-conformance-test-suite`

## Commands

```bash
go build ./...          # build all packages
go test ./...           # run all tests
go test ./...           # unit tests of the suite itself
go run ./cmd/suite run --cmd <harness> --tests XV-8   # run catalogue tests against a harness
eval "$(sdks/<name>/build.sh [version])"              # build a harness at its pinned or another SDK version
go run ./cmd/suite summary a.json b.json              # compare results files across SDKs/versions
go vet ./...            # static analysis
```

## Architecture

### Control Flow

The suite drives each test case by:
1. Creating a fresh UDS path under a temp directory
2. Spawning `<cmd> <args>` with `SPIFFE_ENDPOINT_SOCKET=unix://<tmp-socket-path>`
3. Reading stdout until `READY` (`SPIFFE_HARNESS_VERSION=1`, `SPIFFE_X509_PORT`, `SPIFFE_CONTROL_PORT`)
4. Running the test case (probing the SDK's exposed ports)
5. Terminating the subprocess and cleaning up

### Key Components

- **Mock Workload API server** — gRPC server over UDS implementing the SPIFFE Workload API; issues X.509 and JWT SVIDs under full test control
- **Test harness runner** — subprocess lifecycle (own process group, SIGTERM then SIGKILL), stdout parsing, readiness detection (10s default timeout), stderr tail in errors
- **X.509 TLS prober** — dials the SDK's X.509 port via mTLS and inspects the presented certificate chain
- **Control-port client** — HTTP client for the harness's v1 control endpoints (JWT validate/fetch, X.509 dial)
- **CA / key factory** — generates ephemeral trust domains, CA certs, and leaf SVIDs per test case

### Isolation Model

Each test case gets a fresh subprocess and UDS socket. No state is shared between test cases.

### SDK Harness Contract

Defined in `docs/HARNESS_CONTRACT.md` (v1). Harnesses live in `sdks/<name>/`; `sdks/go-spiffe` is the reference (its own Go module). Each has a `build.sh [version]` that builds it at its pinned or another SDK version and prints `cmd=`/`args=`/`ready_timeout=`; CI's matrix in `.github/workflows/conformance-examples.yml` runs each SDK at several versions and the `summary` job compares them. Test cases and their spec references are defined in `docs/TEST_CATALOGUE.md`.

Test results (PASS/FAIL/SKIP) never fail a run; only ERROR (test could not be executed) does. Tests return `suite.ExecErrorf` for setup problems and `suite.Skipf` when the harness lacks a capability.

### Test Cases

Every test case implements an entry of `docs/TEST_CATALOGUE.md` and is registered with `suite.Register(suite.TestCase{ID, Description, Level, Feature, Ref, Options, Run})`. Packages: `tests/workload` (EP, WA, HX), `tests/x509` (XS, XV, XF, XK, ID-1/x509-*), `tests/jwt` (JV, ID), `tests/jwtbundle` (JB, JF, JK). Key-type matrices (XK, JK) iterate `ca.KeyTypes()`.

Rules for tests: a positive control before every negative assertion; barrier updates (`PushX509AndWait`, `WaitForSVID`, `WaitForJWTAccepted`) instead of sleeps; `suite.ExecErrorf` for suite-side failures, plain errors for SDK misbehaviour.

### CLI

```
suite run --cmd <binary> --args <arg1,arg2,...> [--tests IDs/groups] [--parallel N] [--output json] [--results-file f] [--sdk-name n] [--sdk-version v]
suite summary <results.json>...
```

The report includes per-level counts and a conformance claim per feature (from its MUST tests).
