# Baseline Policy Templates (Lite: Tiers 1 & 2)

## Tier 1 — Read-Only Analysis

```yaml
tier: 1
paths:
  allow:
    - ./src
    - ./docs
  deny:
    - ~/.ssh
    - ~/.aws
    - ./.env
commands:
  allow:
    - /usr/bin/git
    - /usr/bin/rg
network:
  mode: none
  allow_domains: []
limits:
  timeout_seconds: 120
  max_output_bytes: 524288
```

## Tier 2 — Workspace Build & Test

```yaml
tier: 2
paths:
  allow:
    - ./src
    - ./tests
  deny:
    - ~/.ssh
    - ~/.aws
    - ./.env
commands:
  allow:
    - /usr/bin/git
    - /usr/bin/cargo
network:
  mode: allowlist
  allow_domains:
    - index.crates.io
limits:
  timeout_seconds: 300
  max_output_bytes: 1048576
```
