# Contributing to WAVEX

Thank you for helping. Bug reports, fixes, tests, documentation and reviews are all welcome. Security problems go
through [SECURITY.md](SECURITY.md), not public issues.

This repository is the protocol, WAVEX Core, the Gateway and the CLI. The SDK and the apps have their own:
[wavex-sdk](https://github.com/wavexVPN/wavex-sdk) and [wavex-connect](https://github.com/wavexVPN/wavex-connect).

## The code

```text
core/            WAVEX Core: the protocol engine (Go package core)  ·  core/tun: Linux TUN
gateway/         WAVEX Gateway: the server and the operator command (wavex-gateway)
cli/             the wavex command: the Linux client
tools/loadtest/  thousands of simulated devices against one server
rfcs/            proposed protocol changes
```

## Build and test

Go is the only requirement (version in `go.mod`). The gateway and client are Linux programs; the core builds
everywhere.

```sh
go vet ./...
go test -race ./...
go test -run='^$' -fuzz=FuzzServerHandshake -fuzztime=5m ./core     # each Fuzz* in core/fuzz_test.go
go build -o wavex-gateway ./gateway && go build -o wavex ./cli
```

CI runs the same, plus `gofmt`. A change to anything that parses network input should come with a fuzz target or
extend one.

## Pull requests

- Small and focused, with a test for new behaviour.
- `gofmt`ed. Comments say *why*, not what.
- Protocol changes (anything on the wire or that compatibility depends on) need an RFC first: see
  [GOVERNANCE.md](GOVERNANCE.md).
- Sign off each commit (`git commit -s`): it certifies you may contribute the change under the project's licence
  ([Developer Certificate of Origin](https://developercertificate.org/)).

Contributions need the [WAVEX Contributor License Agreement](CLA.md): add the line it gives to your pull request's
description. It lets WAVEINNO keep offering WAVEX under the Business Source License, under Apache-2.0 after each
version's Change Date, and under commercial licences, with your work included. You keep your copyright.
