# Zero-dependency deterministic YAML subset parser and rule engine for sandbox policies

Status: accepted (generated, pending human review)

## Context

The `agent-sandbox-policy` CLI and library must deterministically generate and validate `policy.yaml` files across 4 risk tiers and 8 security rules (SK010-R01 to SK010-R08) without external crate dependencies, network calls, or environment variable reads, while providing POSIX sh/awk equivalents for Lite and Pro skill packs.

## Decision

Implement a strict, bounded (64 KiB) line-oriented parser in standard-library Rust that tracks YAML source line numbers for every field and list entry, paired with a deterministic rule engine (`validate_policy`) sorted by line and rule ID, and mirror the exact rule semantics in POSIX awk scripts for the Lite (R01-R03) and Pro (R01-R08) skills.

## Consequences

Zero external dependencies in Cargo.toml, fast compilation, exact 1-based line reporting for every finding, byte-identical JSON and Markdown output across runs, and 100% offline portability.
