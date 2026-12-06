# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-06

### Added

- First public release.
- Planning engine with a planner/worker loop over a per-project SQLite store.
- CLI, MCP server and web UI over one project folder per engagement.
- Scope-enforced egress with traffic capture; OAST (interactsh) support.
- Worker tooling: batched `dns_resolve` and a local `crypto` tool
  (JWT/JWE, X.509/x5c, keygen, encoding, hashing).
- Optional local tool-result filter to cut noise from target-sourced output.
