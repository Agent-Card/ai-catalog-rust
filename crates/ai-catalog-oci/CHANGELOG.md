# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0](https://github.com/Agent-Card/ai-catalog-rust/compare/ai-catalog-oci-v0.4.0...ai-catalog-oci-v0.5.0) - 2026-11-30

### Added

- [**breaking**] align with AI Catalog spec v0.9.0 ([#69](https://github.com/Agent-Card/ai-catalog-rust/pull/69))

## [0.4.0](https://github.com/Agent-Card/ai-catalog-rust/compare/ai-catalog-oci-v0.3.0...ai-catalog-oci-v0.4.0) - 2026-11-05

### Added

- *(oci)* store the Sigstore bundle with a Cosign signature ([#64](https://github.com/Agent-Card/ai-catalog-rust/pull/64))
- [**breaking**] align the trust model with spec #117 ([#59](https://github.com/Agent-Card/ai-catalog-rust/pull/59))

### Fixed

- *(oci)* carry the signed trust manifest payload in its referrer ([#63](https://github.com/Agent-Card/ai-catalog-rust/pull/63))

## [0.3.0](https://github.com/Agent-Card/ai-catalog-rust/compare/ai-catalog-oci-v0.2.1...ai-catalog-oci-v0.3.0) - 2026-10-19

### Added

- add known media type constants ([#23](https://github.com/Agent-Card/ai-catalog-rust/pull/23))

### Other

- [**breaking**] rework validation around stable codes and the did:web profile ([#50](https://github.com/Agent-Card/ai-catalog-rust/pull/50))

## [0.2.1](https://github.com/Agent-Card/ai-catalog-rust/compare/ai-catalog-oci-v0.2.0...ai-catalog-oci-v0.2.1) - 2026-09-01

### Other

- remove AGNTCY references, migrate to trusted publishing ([#16](https://github.com/Agent-Card/ai-catalog-rust/pull/16))

## [0.2.0](https://github.com/agntcy/ai-catalog-rust/compare/ai-catalog-oci-v0.1.0...ai-catalog-oci-v0.2.0) - 2026-08-13

### Added

- align model, validation, and trust analysis with the AI Catalog specification ([#14](https://github.com/agntcy/ai-catalog-rust/pull/14))

## [0.1.0](https://github.com/agntcy/ai-catalog-rust/releases/tag/ai-catalog-oci-v0.1.0) - 2026-08-04

### Added

- *(cli)* Phase 2 refactor — consumer commands, OCI consumer path, test coverage, docs ([#4](https://github.com/agntcy/ai-catalog-rust/pull/4))
- add cosign verification artifacts to OCI layouts
- bootstrap ai-catalog-rust toolkit

### Fixed

- resolve CI lint failures

### Other

- add metadata and release crates ([#10](https://github.com/agntcy/ai-catalog-rust/pull/10))
