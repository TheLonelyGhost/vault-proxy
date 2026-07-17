# vault-proxy-quality Specification

## Purpose

Define dependency, coverage, parity, task, and lint quality requirements for `vault-proxy`.

## Requirements

### Requirement: Vault dependency exclusion
The system SHALL NOT depend on `github.com/hashicorp/vault`, `github.com/hashicorp/vault/api`, or other Vault internal packages in production code.

#### Scenario: Dependency check passes
- **WHEN** dependency checks inspect the module graph
- **THEN** no forbidden Vault module import SHALL appear in production packages.

### Requirement: Coverage threshold
The system SHALL enforce at least 80% automated Go test coverage for the repository.

#### Scenario: Coverage below threshold fails
- **WHEN** test coverage is below 80%
- **THEN** the coverage task SHALL fail non-zero and report the measured coverage.

### Requirement: Parity verification
The system SHALL include parity-oriented tests or documented checks that compare observable behavior against one pinned Vault Proxy version per run where feasible.

#### Scenario: CLI help parity checked
- **WHEN** parity tests run in an environment with the pinned compatible Vault binary
- **THEN** the tests SHALL compare relevant `vault proxy` and `vault-proxy` observable CLI behavior.

#### Scenario: Proxy behavior parity checked
- **WHEN** parity tests run with a Vault dev server and representative proxy configuration
- **THEN** the tests SHALL compare representative request/response behavior between Vault Proxy and `vault-proxy`.

#### Scenario: Pinned Vault version mismatch fails clearly
- **WHEN** parity tests run and the available `vault` binary version differs from the configured pinned version
- **THEN** the tests SHALL fail clearly before comparing behavior.

#### Scenario: Closed parity gaps are exercised
- **WHEN** parity tests run with prerequisites for a closed parity gap
- **THEN** the tests SHALL compare representative logging, consistency, static cache header, persistent cache, listener, or auto-auth behavior for that gap against the pinned Vault Proxy version.

### Requirement: Developer tasks
The system SHALL provide task targets for build, install, format, vet, lint, vulnerability checks, nil checks where practical, tests, coverage enforcement, cross-compilation, run, and clean.

#### Scenario: Default task runs quality checks
- **WHEN** a developer runs the default task
- **THEN** it SHALL run lint, vet, and tests.

### Requirement: Lint configuration
The system SHALL provide a GolangCI-Lint configuration adapted to this repository with security, correctness, style, and formatting checks.

#### Scenario: Lint task uses configuration
- **WHEN** a developer runs the lint task
- **THEN** `golangci-lint` SHALL run using the repository `.golangci.yml`.
