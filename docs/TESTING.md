# Testing

## Coverage

`tests/api.rs` provides comprehensive integration and property tests. The test suite covers:

- Initialization: Generates valid templates for all tiers 1-4.
- Rule Enforcement: Positive and negative fixture cases for rules SK010-R01 through SK010-R08.
- Parser: Validates correct handling of malformed input and size limits.
- Determinism: Ensures identical outputs across multiple runs.
- CLI: Verifies exit codes and flag handling.