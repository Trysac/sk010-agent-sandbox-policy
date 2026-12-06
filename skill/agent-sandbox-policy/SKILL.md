---
name: agent-sandbox-policy
description: "Design and validate a sandbox policy for an autonomous agent: allowed paths, commands and network by risk tier, with templates and a validator. Decides isolation level; does not build containers. Use when letting an agent run unattended or choosing its isolation level."
metadata:
  version: "1.0.0"
---

# Agent Sandbox Policy (Lite)

Use this skill when the user asks:
- "What sandbox do I need for this agent?"
- "Design the policy for paths, commands, and network"
- "Validate my policy.yaml"
- "I want to run the agent unsupervised, what limits should I set?"

## When NOT to use

- Building or hardening the container image the agent runs in: this skill decides the isolation level; use dockerfile-hardening for the image itself.
- Tightening allow and deny rules in an existing Claude Code settings file: use agent-config-audit.
- CI runners where the agent acts through workflows: use agent-ci-hardening for token permissions and untrusted inputs.
- Enforcing the policy at runtime: the validator checks the policy file; it does not launch a sandbox or block any command itself.
- Choosing which tools the agent needs before any policy exists: map assets and blast radius with agent-threat-model first.

## Agent Flow (Lite — Tiers 1 & 2, Rules R01–R03)

1. **Classify Risk Tier (1 or 2)**: Use the questionnaire in `references/risk-questionnaire-lite.md` to classify whether the agent task is Tier 1 (read-only analysis) or Tier 2 (workspace code modification).
2. **Generate `policy.yaml` from Template**: Copy the Tier 1 or Tier 2 baseline from `references/templates-lite.md`.
3. **Customize Paths and Commands**: Adjust `paths.allow` and `commands.allow` with the user while preserving explicit credential denies (`~/.ssh`, `~/.aws`, `./.env`).
4. **Validate `policy.yaml`**: Run the offline POSIX awk validator script on the user's policy file:
   ```sh
   sh skill/agent-sandbox-policy/scripts/validate-lite.sh policy.yaml
   ```
5. **Recommend Isolation Boundary**:
   - **Tier 1**: OS user permissions with read-only workspace mount.
   - **Tier 2**: Rootless devcontainer with workspace-only volume mount.
6. **Document Accepted Exceptions**: Record any user-approved path or binary additions.
7. **Re-validate After Changes**: Run `validate-lite.sh` again after every edit until it exits with code `0`.

## Running the Validator Script

```sh
sh skill/agent-sandbox-policy/scripts/validate-lite.sh path/to/policy.yaml
```

- Prints findings as `file:line: RULE message`.
- Checks `SK010-R01` (root/home path allowed), `SK010-R02` (missing credential path denies), and `SK010-R03` (relative command names).
- Exit codes: `0` (no findings), `1` (findings detected), `2` (usage error or unreadable file).
