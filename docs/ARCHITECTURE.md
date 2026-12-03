# Architecture

## Purpose

`agent-sandbox-policy` provides a static analysis tool and library to design and validate sandbox policies for autonomous agents, ensuring isolation boundaries align with defined risk tiers.

## Shape

- The crate exposes public validation and formatting functions in `src/lib.rs`.
- No global mutable state or side effects; the library is pure logic.
- The CLI (`src/main.rs`) wraps library functions, handling CLI args and I/O.
- Internal parsing follows strictly bounded limits to prevent resource exhaustion.

## Quality contract

`scripts/check` defines gate thresholds, including strict linting (clippy, rustfmt) and test coverage requirements.