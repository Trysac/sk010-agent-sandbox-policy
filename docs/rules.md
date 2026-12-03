# Policy Validation Rules (`SK010-R01` .. `SK010-R08`)

## SK010-R01 — Allowed path includes `~` or `/`

- **What**: Detects `paths.allow` entries that grant access to `/`, `/*`, `~`, `~/...`, `/home`, `/Users`, or `/root`.
- **Why**: Allowing the root filesystem or user home directory exposes host binaries, personal files, and other repositories to the autonomous agent.
- **Fix**: Scope `paths.allow` to relative subdirectories inside the project workspace (for example `./src`, `./tests`).
- **Heuristic caveat**: Performs lexical path inspection; it does not resolve filesystem symlinks on disk.

## SK010-R02 — Credential path not denied

- **What**: Verifies that `paths.deny` explicitly blocks `~/.ssh`, `~/.aws`, and `./.env`.
- **Why**: Autonomous agents frequently search the workspace and home directory for context; without explicit deny rules, secrets and SSH keys can be read or exfiltrated.
- **Fix**: Include `~/.ssh`, `~/.aws`, and `./.env` under `paths.deny`.
- **Heuristic caveat**: Checks the canonical credential paths; custom secret files outside this list must be added manually.

## SK010-R03 — Allowed command specified by name instead of absolute path

- **What**: Flags entries in `commands.allow` that do not start with `/` or that contain `..` segments.
- **Why**: Allowing bare command names like `git` or `cargo` lets an agent hijack execution by placing a malicious binary earlier in `PATH`.
- **Fix**: Use immutable absolute binary paths such as `/usr/bin/git`.
- **Heuristic caveat**: Validates path syntax statically without verifying whether the binary exists on the target host.

## SK010-R04 — Unrestricted shell interpreter allowed

- **What**: Detects shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `pwsh`, `cmd`) in `commands.allow`.
- **Why**: Allowing an arbitrary shell interpreter lets the agent chain arbitrary subcommands and bypass command allowlists.
- **Fix**: Remove shell interpreters from `commands.allow` and list specific tool binaries directly.
- **Heuristic caveat**: Matches known shell binary basenames; custom wrapper binaries with non-standard names are not flagged.

## SK010-R05 — Open network in high risk tier

- **What**: Flags `network.mode: open` (or `any`/`full`/`all`) when `tier` is `3` or `4`.
- **Why**: High-risk and unsupervised tasks have higher blast radius and must never have unrestricted outbound network access.
- **Fix**: Use `network.mode: allowlist` (Tier 3) or `network.mode: none` (Tier 4).
- **Heuristic caveat**: Evaluates declared policy configuration only; actual firewall enforcement depends on the runtime container/VM.

## SK010-R06 — Broad wildcard domain in allowlist

- **What**: Detects overly broad wildcards in `network.allow_domains` such as `*`, `*.*`, or top-level domain wildcards like `*.com`.
- **Why**: Broad domain wildcards allow data exfiltration to arbitrary attacker-controlled hosts under public TLDs.
- **Fix**: Specify exact FQDNs (e.g., `index.crates.io`) or multi-label organizational subdomains (`*.internal.example.com`).
- **Heuristic caveat**: Uses label-count inspection and does not query the Public Suffix List for multi-part TLDs like `.co.uk`.

## SK010-R07 — Missing time limit or output size limit

- **What**: Flags policies missing `limits.timeout_seconds` (`1..=86400`) or `limits.max_output_bytes` (`1..=104857600`).
- **Why**: Unbounded execution time or log output enables runaway loops, denial-of-service, and context-window exhaustion.
- **Fix**: Set positive integer bounds for both `timeout_seconds` and `max_output_bytes` under `limits:`.
- **Heuristic caveat**: Enforces upper bounds (`86400` seconds and `100 MiB`); workloads needing tighter caps should lower them.

## SK010-R08 — Policy controls weaker than declared risk tier

- **What**: Checks cross-field invariants required by the declared `tier` (e.g., Tier 1 and Tier 4 require `network.mode: none`; Tier 4 requires `timeout_seconds <= 300`; Tier >= 2 forbids `network.mode: open`).
- **Why**: Prevents declaring a high-assurance tier while configuring permissive controls that undermine the tier's isolation model.
- **Fix**: Align `network.mode`, `paths.allow`, and `limits.timeout_seconds` with the requirements of the declared `tier`.
- **Heuristic caveat**: Validates structural tier invariants; human review is still required for domain-specific business logic.
