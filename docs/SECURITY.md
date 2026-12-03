# Security & Threat Model

## Threat Model

`agent-sandbox-policy` processes potentially untrusted `policy.yaml` content.

- **Defended**: Resource exhaustion via `MAX_POLICY_BYTES` (64 KiB) limit on all inputs.
- **Defended**: Arbitrary code execution (the tool is a static analyzer; it never executes the analyzed code).
- **Not Defended**: The tool is designed for local static analysis; it does not implement authentication or authorization for access to the YAML files themselves.