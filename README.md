# agent-sandbox-policy

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Trysac/sk010-agent-sandbox-policy/actions/workflows/ci.yml/badge.svg)](https://github.com/Trysac/sk010-agent-sandbox-policy/actions/workflows/ci.yml)

Design and validate a sandbox policy for an autonomous agent: allowed paths, commands and network by risk tier, with templates and a validator. Decides isolation level; does not build containers

## Problem

Describe in two or three sentences the concrete problem this utility solves, who hits it, and what
they do today without it. Replace this paragraph when the first real feature lands.

## Install

```sh
cargo add trysac-agent-sandbox-policy --git https://github.com/Trysac/sk010-agent-sandbox-policy
```

Requires Rust 1.88 or newer. No dependencies outside the standard library.

## Usage

```rust
use agent_sandbox_policy::{Error, normalize};

// normalize trims surrounding whitespace and lower-cases the text.
assert_eq!(normalize("  Hello World ").as_deref(), Ok("hello world"));

// Blank input is rejected explicitly instead of returning an empty string.
assert_eq!(agent_sandbox_policy::normalize("   "), Err(Error::Blank));
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) and [decisions](docs/decisions/)
- [Testing](docs/TESTING.md) and [security](docs/SECURITY.md)
- [Project record](docs/PROJECT.md) and [stack](docs/STACK.md)
- [Changelog](CHANGELOG.md) and [contributing guide](CONTRIBUTING.md)

## License

[MIT](LICENSE) (c) 2026 Miguel Gomez
