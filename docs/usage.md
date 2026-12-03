# CLI Usage Reference

`agent-sandbox-policy` is a deterministic offline CLI tool that generates and validates sandbox policy declarations (`policy.yaml`) for autonomous coding and operations agents.

## Commands

### `init`

Generates a baseline `policy.yaml` on standard output for the given risk tier (`1..4`).

```bash
agent-sandbox-policy init --tier <1..4>
```

### `validate`

Validates `<policy.yaml>` against rules `SK010-R01` through `SK010-R08`.

```bash
agent-sandbox-policy validate <policy.yaml> [--format json|md]
```

### `explain`

Validates `<policy.yaml>` and includes the isolation architecture rationale and per-finding remediation guidance.

```bash
agent-sandbox-policy explain <policy.yaml> [--format json|md]
```

## Flags

- `--tier <1..4>`: Required for `init`. Selects the risk tier template.
- `--format json|md`: Selects JSON or Markdown output for `validate` and `explain` (defaults to `md`).
- `-h`, `--help`: Prints usage instructions.

## Exit codes

- `0`: Command succeeded with zero findings.
- `1`: One or more validation findings of severity `error` were reported.
- `2`: Invalid CLI arguments, file larger than 64 KiB, missing file, or malformed YAML.
