# Stack

## Used

| Tool | Why |
|---|---|
| Rust 2024 edition | Standard library only; safe, performant memory management. |
| Cargo | Dependency management and build orchestration. |
| proptest | Property-based testing for parser robustness. |
| llvm-cov | Line coverage measurement. |
| clippy | Strict linting of the codebase. |

## Discarded

| Tool | Why not |
|---|---|
| Serde | Avoided to keep the repository dependency-free; manual parsing is sufficient for the `policy.yaml` schema. |