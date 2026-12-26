# agent-sandbox-policy

Design and validate a sandbox policy for an autonomous agent. Validates risk-tier-based policies for paths, commands, and network configurations.

## Install

```bash
cargo install --path .
```

## Use it in an agent

The skill is the folder `skill/agent-sandbox-policy/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk010-agent-sandbox-policy.git
mkdir -p ~/.claude/skills
cp -r sk010-agent-sandbox-policy/skill/agent-sandbox-policy ~/.claude/skills/
```

Start a new session and ask for the task ("Write a sandbox policy for this coding agent.") or call it by name: `/agent-sandbox-policy`.

## Usage

```bash
agent-sandbox-policy init --tier 2 > policy.yaml
agent-sandbox-policy validate policy.yaml --format md
```

Library usage:

```rust
use agent_sandbox_policy::{generate_template, parse_policy, validate_policy};
let yaml = generate_template(2).unwrap();
let policy = parse_policy(&yaml).unwrap();
let report = validate_policy(&policy, "policy.yaml");
assert!(report.valid);
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Valid policy, no findings |
| 1 | Validation findings detected (error severity) |
| 2 | Usage, I/O, or parsing error |

Why not u030-agent-sandbox? That utility enforces policy at runtime. This tool designs and validates policies before execution.

See [docs/SECURITY.md](docs/SECURITY.md).