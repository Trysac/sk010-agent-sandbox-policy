# Risk Tier Questionnaire (Lite: Tiers 1 & 2)

Ask the user these questions before drafting `policy.yaml`:

1. **Does the agent only read files and produce a report, or does it edit/compile code?**
   - Read-only inspection -> **Tier 1**
   - Edits workspace files or runs build/test commands -> **Tier 2**
2. **Which workspace subdirectories does the agent genuinely need?**
   - List explicit relative paths (`./src`, `./tests`). Never allow `/` or `~` (`SK010-R01`).
3. **Are credential directories explicitly denied?**
   - Ensure `~/.ssh`, `~/.aws`, and `./.env` are listed under `paths.deny` (`SK010-R02`).
4. **Which binaries must the agent execute?**
   - Resolve every tool to an absolute path such as `/usr/bin/git` (`SK010-R03`).
