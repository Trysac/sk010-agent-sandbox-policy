# Project record

## Objective

Design and validate a sandbox policy for an autonomous agent: allowed paths, commands and network by risk tier, with templates and a validator.

## Scope

- In scope: CLI interface, YAML parser, validation engine for SK010-R01 to R08, isolation recommendations.
- Out of scope: Building containers, VM management, runtime enforcement, network firewall configuration.

## Effort metrics

| Metric | Value |
|---|---|
| Tokens (input / output) | 1741834 / 45103 |
| Hours (human) | pending measurement |
| Cost (USD) | 1.0141 |

## Factory run sk010 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | generation | google/gemini-4-argon | yes | 6647 | 25460 | 0 | 0 | 0.5358 |
| 2026-12-03 | fix-1 | google/gemini-3.8-flash | no | 197247 | 13377 | 0 | 532626 | 0.2380 |
| 2026-12-03 | fix-2 | google/gemini-3.8-flash | no | 97869 | 4312 | 0 | 391653 | 0.1189 |
| 2026-12-03 | audit | google/gemini-3.8-flash | no | 109956 | 693 | 0 | 383403 | 0.1138 |
| 2026-12-03 | docs | google/gemini-3.1-flash-lite | no | 22433 | 1261 | 0 | 0 | 0.0075 |

Total: $1.0141. Prices: vertex line, as measured by its adapter. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).
