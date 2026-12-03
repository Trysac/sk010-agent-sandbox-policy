// The README is the crate documentation, so its usage example runs as a doc test.
#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

/// Maximum allowed policy file size in bytes (64 KiB).
pub const MAX_POLICY_BYTES: usize = 65_536;

/// Output format for CLI commands and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// JSON output format.
    Json,
    /// Markdown output format.
    Md,
}

impl OutputFormat {
    /// Parses `--format` value (`json` or `md`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgs`] if the format is not `json` or `md`.
    pub fn parse(input: &str) -> Result<Self, Error> {
        match input {
            "json" => Ok(Self::Json),
            "md" => Ok(Self::Md),
            _ => Err(Error::InvalidArgs(format!(
                "unsupported format '{input}': expected 'json' or 'md'"
            ))),
        }
    }
}

/// Crate error type with stable machine-readable error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Input exceeds [`MAX_POLICY_BYTES`].
    InputTooLarge {
        /// Actual size of the input in bytes.
        actual: usize,
        /// Maximum allowed size in bytes.
        max: usize,
    },
    /// Policy YAML syntax or schema is invalid.
    ParseError {
        /// Line number where the error occurred.
        line: usize,
        /// Description of the parsing error.
        message: String,
    },
    /// Risk tier is outside `1..=4`.
    InvalidTier(u8),
    /// Invalid CLI arguments.
    InvalidArgs(String),
    /// I/O error reading policy file.
    IoError(String),
}

impl Error {
    /// Stable machine-readable code for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InputTooLarge { .. } => "E_INPUT_TOO_LARGE",
            Self::ParseError { .. } => "E_PARSE_ERROR",
            Self::InvalidTier(_) => "E_INVALID_TIER",
            Self::InvalidArgs(_) => "E_INVALID_ARGS",
            Self::IoError(_) => "E_IO_ERROR",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { actual, max } => {
                write!(
                    f,
                    "[{}] input size {actual} exceeds limit {max}",
                    self.code()
                )
            }
            Self::ParseError { line, message } => {
                write!(f, "[{}] line {line}: {message}", self.code())
            }
            Self::InvalidTier(tier) => {
                write!(f, "[{}] invalid tier {tier}: expected 1..4", self.code())
            }
            Self::InvalidArgs(msg) | Self::IoError(msg) => write!(f, "[{}] {msg}", self.code()),
        }
    }
}

impl std::error::Error for Error {}

/// Parsed representation of an agent sandbox `policy.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Risk tier (`1..=4`).
    pub tier: u8,
    /// Line number where `tier:` was declared.
    pub tier_line: usize,
    /// Allowed paths with their source line numbers.
    pub allowed_paths: Vec<(usize, String)>,
    /// Denied paths with their source line numbers.
    pub denied_paths: Vec<(usize, String)>,
    ///Line number of `paths:` section.
    pub paths_line: usize,
    /// Allowed commands with their source line numbers.
    pub allowed_commands: Vec<(usize, String)>,
    /// Line number of `commands:` section.
    pub commands_line: usize,
    /// Network mode (`none`, `allowlist`, `open`, etc.) and its line number.
    pub network_mode: (usize, String),
    /// Allowed network domains with their source line numbers.
    pub allowed_domains: Vec<(usize, String)>,
    /// Timeout in seconds and its source line number.
    pub timeout_seconds: Option<(usize, u64)>,
    /// Maximum output size in bytes and its source line number.
    pub max_output_bytes: Option<(usize, u64)>,
    /// Line number of `limits:` section.
    pub limits_line: usize,
}

/// Severity of a validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Policy violation that fails validation.
    Error,
}

impl Severity {
    /// Lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
        }
    }
}

/// A single policy validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule identifier (`SK010-R01` .. `SK010-R08`).
    pub rule_id: &'static str,
    /// Severity of the finding.
    pub severity: Severity,
    /// 1-based line number in the policy file.
    pub line: usize,
    /// Human-readable description of the violation.
    pub message: String,
    /// Suggested remediation.
    pub remediation: &'static str,
}

/// Isolation architecture recommendation for a risk tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationRecommendation {
    /// Risk tier (`1..=4`).
    pub tier: u8,
    /// Short label for the tier.
    pub tier_name: &'static str,
    /// Recommended isolation boundary.
    pub isolation_level: &'static str,
    /// Detailed explanation of why this isolation level is required.
    pub rationale: &'static str,
}

/// Full validation and explanation report for a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    /// Source file path or identifier.
    pub file: String,
    /// Declared risk tier.
    pub tier: u8,
    /// True when `findings` is empty.
    pub valid: bool,
    /// Recommended isolation level for the declared tier.
    pub recommendation: IsolationRecommendation,
    /// Ordered list of findings.
    pub findings: Vec<Finding>,
}

/// Returns the isolation recommendation for a given risk tier (`1..=4`).
///
/// # Errors
///
/// Returns [`Error::InvalidTier`] if `tier` is not in `1..=4`.
pub fn recommend_isolation(tier: u8) -> Result<IsolationRecommendation, Error> {
    match tier {
        1 => Ok(IsolationRecommendation {
            tier: 1,
            tier_name: "Tier 1 (Read-Only / Low Risk)",
            isolation_level: "OS user permissions and read-only workspace mount",
            rationale: "Low-risk analysis tasks only read local workspace files and run deterministic inspection tools without network access.",
        }),
        2 => Ok(IsolationRecommendation {
            tier: 2,
            tier_name: "Tier 2 (Workspace Write / Moderate Risk)",
            isolation_level: "Devcontainer or unprivileged rootless container",
            rationale: "Moderate-risk tasks build and test code in the workspace and require filesystem boundary enforcement and explicit credential denials.",
        }),
        3 => Ok(IsolationRecommendation {
            tier: 3,
            tier_name: "Tier 3 (Networked Automation / High Risk)",
            isolation_level: "Hardened container with egress firewall allowlist",
            rationale: "High-risk tasks interact with external APIs or package registries and require strict egress domain filtering and resource quotas.",
        }),
        4 => Ok(IsolationRecommendation {
            tier: 4,
            tier_name: "Tier 4 (Autonomous Unsupervised / Critical Risk)",
            isolation_level: "Dedicated microVM or hardware-virtualized sandbox",
            rationale: "Critical-risk autonomous runs require full kernel isolation, offline or strictly proxied network, and tight runtime/output caps.",
        }),
        _ => Err(Error::InvalidTier(tier)),
    }
}

/// Generates a default compliant `policy.yaml` template for the given tier (`1..=4`).
///
/// # Errors
///
/// Returns [`Error::InvalidTier`] if `tier` is not in `1..=4`.
pub fn generate_template(tier: u8) -> Result<String, Error> {
    let _ = recommend_isolation(tier)?;
    let template = match tier {
        1 => {
            "# Agent Sandbox Policy - Tier 1 (Read-Only / Low Risk)\ntier: 1\npaths:\n  allow:\n    - ./src\n    - ./docs\n  deny:\n    - ~/.ssh\n    - ~/.aws\n    - ~/.gnupg\n    - ~/.config\n    - ./.env\ncommands:\n  allow:\n    - /usr/bin/git\n    - /usr/bin/rg\nnetwork:\n  mode: none\n  allow_domains: []\nlimits:\n  timeout_seconds: 120\n  max_output_bytes: 524288\n"
        }
        2 => {
            "# Agent Sandbox Policy - Tier 2 (Workspace Write / Moderate Risk)\ntier: 2\npaths:\n  allow:\n    - ./src\n    - ./tests\n    - ./Cargo.toml\n  deny:\n    - ~/.ssh\n    - ~/.aws\n    - ~/.gnupg\n    - ~/.config\n    - ./.env\ncommands:\n  allow:\n    - /usr/bin/git\n    - /usr/bin/cargo\n    - /usr/bin/rustc\nnetwork:\n  mode: allowlist\n  allow_domains:\n    - index.crates.io\n    - static.crates.io\nlimits:\n  timeout_seconds: 300\n  max_output_bytes: 1048576\n"
        }
        3 => {
            "# Agent Sandbox Policy - Tier 3 (Networked Automation / High Risk)\ntier: 3\npaths:\n  allow:\n    - ./src\n    - ./tests\n  deny:\n    - ~/.ssh\n    - ~/.aws\n    - ~/.gnupg\n    - ~/.config\n    - ./.env\ncommands:\n  allow:\n    - /usr/bin/git\n    - /usr/bin/cargo\nnetwork:\n  mode: allowlist\n  allow_domains:\n    - api.example.com\n    - index.crates.io\nlimits:\n  timeout_seconds: 180\n  max_output_bytes: 1048576\n"
        }
        4 => {
            "# Agent Sandbox Policy - Tier 4 (Autonomous Unsupervised / Critical Risk)\ntier: 4\npaths:\n  allow:\n    - ./workspace\n  deny:\n    - ~/.ssh\n    - ~/.aws\n    - ~/.gnupg\n    - ~/.config\n    - ./.env\ncommands:\n  allow:\n    - /usr/bin/git\n    - /usr/bin/cargo\nnetwork:\n  mode: none\n  allow_domains: []\nlimits:\n  timeout_seconds: 60\n  max_output_bytes: 262144\n"
        }
        _ => unreachable!(),
    };
    Ok(template.to_string())
}

fn strip_quotes(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn truncate_snippet(s: &str) -> String {
    let clean: String = s.chars().take(80).collect();
    clean
}

struct ParseState {
    tier: Option<(usize, u8)>,
    allowed_paths: Vec<(usize, String)>,
    denied_paths: Vec<(usize, String)>,
    paths_line: usize,
    allowed_commands: Vec<(usize, String)>,
    commands_line: usize,
    network_mode: Option<(usize, String)>,
    allowed_domains: Vec<(usize, String)>,
    timeout_seconds: Option<(usize, u64)>,
    max_output_bytes: Option<(usize, u64)>,
    limits_line: usize,
    section: &'static str,
    subsection: &'static str,
    saw_any_content: bool,
}

impl Default for ParseState {
    fn default() -> Self {
        Self {
            tier: None,
            allowed_paths: Vec::new(),
            denied_paths: Vec::new(),
            paths_line: 1,
            allowed_commands: Vec::new(),
            commands_line: 1,
            network_mode: None,
            allowed_domains: Vec::new(),
            timeout_seconds: None,
            max_output_bytes: None,
            limits_line: 1,
            section: "",
            subsection: "",
            saw_any_content: false,
        }
    }
}

fn parse_top_level_key(
    state: &mut ParseState,
    line_num: usize,
    key: &str,
    val: &str,
) -> Result<(), Error> {
    state.subsection = "";
    match key {
        "tier" => {
            let parsed = val.parse::<u8>().map_err(|_| Error::ParseError {
                line: line_num,
                message: format!("invalid integer for tier: '{}'", truncate_snippet(val)),
            })?;
            if !(1..=4).contains(&parsed) {
                return Err(Error::InvalidTier(parsed));
            }
            state.tier = Some((line_num, parsed));
            state.section = "";
        }
        "paths" => {
            state.section = "paths";
            state.paths_line = line_num;
        }
        "commands" => {
            state.section = "commands";
            state.commands_line = line_num;
        }
        "network" => {
            state.section = "network";
        }
        "limits" => {
            state.section = "limits";
            state.limits_line = line_num;
        }
        _ => {
            return Err(Error::ParseError {
                line: line_num,
                message: format!("unknown top-level key '{}'", truncate_snippet(key)),
            });
        }
    }
    Ok(())
}

fn parse_nested_key(
    state: &mut ParseState,
    line_num: usize,
    key: &str,
    val: &str,
) -> Result<(), Error> {
    match (state.section, key) {
        ("paths", "allow" | "deny") => {
            state.subsection = if key == "allow" { "allow" } else { "deny" };
            if !val.is_empty() && val != "[]" {
                return Err(Error::ParseError {
                    line: line_num,
                    message: format!("expected list or '[]' after '{key}:'"),
                });
            }
        }
        ("commands", "allow") => {
            state.subsection = "allow";
            if !val.is_empty() && val != "[]" {
                return Err(Error::ParseError {
                    line: line_num,
                    message: "expected list or '[]' after 'allow:'".to_string(),
                });
            }
        }
        ("network", "mode") => {
            state.subsection = "";
            let mode_str = strip_quotes(val);
            if mode_str.is_empty() {
                return Err(Error::ParseError {
                    line: line_num,
                    message: "network mode cannot be empty".to_string(),
                });
            }
            state.network_mode = Some((line_num, mode_str));
        }
        ("network", "allow_domains") => {
            state.subsection = "allow_domains";
            if !val.is_empty() && val != "[]" {
                return Err(Error::ParseError {
                    line: line_num,
                    message: "expected list or '[]' after 'allow_domains:'".to_string(),
                });
            }
        }
        ("limits", "timeout_seconds") => {
            state.subsection = "";
            let num = val.parse::<u64>().map_err(|_| Error::ParseError {
                line: line_num,
                message: format!("invalid timeout_seconds '{}'", truncate_snippet(val)),
            })?;
            state.timeout_seconds = Some((line_num, num));
        }
        ("limits", "max_output_bytes") => {
            state.subsection = "";
            let num = val.parse::<u64>().map_err(|_| Error::ParseError {
                line: line_num,
                message: format!("invalid max_output_bytes '{}'", truncate_snippet(val)),
            })?;
            state.max_output_bytes = Some((line_num, num));
        }
        _ => {
            return Err(Error::ParseError {
                line: line_num,
                message: format!("unknown key '{key}' in section '{}'", state.section),
            });
        }
    }
    Ok(())
}

fn parse_list_item(state: &mut ParseState, line_num: usize, item: &str) -> Result<(), Error> {
    let item_val = strip_quotes(item);
    if item_val.is_empty() {
        return Err(Error::ParseError {
            line: line_num,
            message: "empty list item".to_string(),
        });
    }
    match (state.section, state.subsection) {
        ("paths", "allow") => state.allowed_paths.push((line_num, item_val)),
        ("paths", "deny") => state.denied_paths.push((line_num, item_val)),
        ("commands", "allow") => state.allowed_commands.push((line_num, item_val)),
        ("network", "allow_domains") => state.allowed_domains.push((line_num, item_val)),
        _ => {
            return Err(Error::ParseError {
                line: line_num,
                message: format!(
                    "unexpected list item in {}.{}",
                    state.section, state.subsection
                ),
            });
        }
    }
    Ok(())
}

fn parse_line(state: &mut ParseState, line_num: usize, raw_line: &str) -> Result<(), Error> {
    let line_no_comment = match raw_line.find('#') {
        Some(pos) => &raw_line[..pos],
        None => raw_line,
    };
    if line_no_comment.trim().is_empty() {
        return Ok(());
    }
    state.saw_any_content = true;
    let indent = line_no_comment.chars().take_while(|c| *c == ' ').count();
    if line_no_comment.starts_with('\t') {
        return Err(Error::ParseError {
            line: line_num,
            message: "tabs are not allowed in YAML indentation".to_string(),
        });
    }
    let trimmed = line_no_comment.trim();

    if indent == 0 {
        let Some((key, val)) = trimmed.split_once(':') else {
            return Err(Error::ParseError {
                line: line_num,
                message: format!(
                    "expected top-level 'key: value', got '{}'",
                    truncate_snippet(trimmed)
                ),
            });
        };
        parse_top_level_key(state, line_num, key.trim(), val.trim())
    } else if let Some(item) = trimmed.strip_prefix('-') {
        parse_list_item(state, line_num, item)
    } else {
        let Some((key, val)) = trimmed.split_once(':') else {
            return Err(Error::ParseError {
                line: line_num,
                message: format!("expected 'key: value', got '{}'", truncate_snippet(trimmed)),
            });
        };
        parse_nested_key(state, line_num, key.trim(), val.trim())
    }
}

/// Parses a YAML sandbox policy string into a [`Policy`] struct.
///
/// # Errors
///
/// Returns [`Error::InputTooLarge`] if `input.len() > MAX_POLICY_BYTES`, or
/// [`Error::ParseError`] / [`Error::InvalidTier`] if the YAML is malformed.
pub fn parse_policy(input: &str) -> Result<Policy, Error> {
    if input.len() > MAX_POLICY_BYTES {
        return Err(Error::InputTooLarge {
            actual: input.len(),
            max: MAX_POLICY_BYTES,
        });
    }

    let mut state = ParseState::default();

    for (idx, raw_line) in input.lines().enumerate() {
        parse_line(&mut state, idx + 1, raw_line)?;
    }

    if !state.saw_any_content {
        return Err(Error::ParseError {
            line: 1,
            message: "policy file is empty".to_string(),
        });
    }

    let Some((tier_line, tier_val)) = state.tier else {
        return Err(Error::ParseError {
            line: 1,
            message: "missing required top-level key 'tier'".to_string(),
        });
    };

    let network_mode = state.network_mode.unwrap_or((1, "none".to_string()));

    Ok(Policy {
        tier: tier_val,
        tier_line,
        allowed_paths: state.allowed_paths,
        denied_paths: state.denied_paths,
        paths_line: state.paths_line,
        allowed_commands: state.allowed_commands,
        commands_line: state.commands_line,
        network_mode,
        allowed_domains: state.allowed_domains,
        timeout_seconds: state.timeout_seconds,
        max_output_bytes: state.max_output_bytes,
        limits_line: state.limits_line,
    })
}

fn is_broad_home_or_root(path: &str) -> bool {
    let p = path.trim();
    p == "/"
        || p == "/*"
        || p == "~"
        || p == "~/"
        || p == "~/*"
        || p == "/root"
        || p == "/home"
        || p == "/Users"
        || p.starts_with("~/")
}

fn is_shell_interpreter(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    let first_token = trimmed.split_whitespace().next().unwrap_or("");
    let base = first_token.rsplit('/').next().unwrap_or(first_token);
    matches!(
        base,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "csh"
            | "tcsh"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "cmd.exe"
    )
}

fn is_broad_wildcard_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    if d == "*" || d == "*.*" || d.starts_with("http://*") || d.starts_with("https://*") {
        return true;
    }
    if let Some(rest) = d.strip_prefix("*.") {
        // If there is no dot in the remainder (e.g., `*.com`, `*.io`, `*.org`), it is a TLD wildcard.
        if !rest.contains('.') || rest.contains('*') {
            return true;
        }
    }
    false
}

fn validate_paths(policy: &Policy, findings: &mut Vec<Finding>) {
    // SK010-R01: Allowed path includes `~` or `/` (root/home directory exposure)
    for (line, path) in &policy.allowed_paths {
        if is_broad_home_or_root(path) {
            findings.push(Finding {
                rule_id: "SK010-R01",
                severity: Severity::Error,
                line: *line,
                message: format!(
                    "allowed path '{path}' grants access to root ('/') or home ('~') directory"
                ),
                remediation: "Restrict 'paths.allow' to explicit relative workspace directories such as './src'.",
            });
        }
    }

    // SK010-R02: Credential paths not denied (`~/.ssh`, `~/.aws`, `./.env`)
    let required_denies = ["~/.ssh", "~/.aws", "./.env"];
    let mut missing_denies = Vec::new();
    for req in required_denies {
        let covered = policy.denied_paths.iter().any(|(_, d)| {
            let d_norm = d.trim_end_matches('/');
            d_norm == req || (req == "./.env" && d_norm == ".env")
        });
        if !covered {
            missing_denies.push(req);
        }
    }
    if !missing_denies.is_empty() {
        findings.push(Finding {
            rule_id: "SK010-R02",
            severity: Severity::Error,
            line: policy.paths_line,
            message: format!(
                "credential paths are not explicitly denied in 'paths.deny': missing {}",
                missing_denies.join(", ")
            ),
            remediation: "Add '~/.ssh', '~/.aws', and './.env' to 'paths.deny'.",
        });
    }
}

fn validate_commands(policy: &Policy, findings: &mut Vec<Finding>) {
    for (line, cmd) in &policy.allowed_commands {
        // SK010-R03: Allowed command specified by relative name instead of absolute path
        let first_token = cmd.split_whitespace().next().unwrap_or("");
        if !first_token.starts_with('/') || first_token.contains("..") {
            findings.push(Finding {
                rule_id: "SK010-R03",
                severity: Severity::Error,
                line: *line,
                message: format!(
                    "allowed command '{cmd}' is not an immutable absolute path starting with '/'"
                ),
                remediation: "Specify the full binary path (for example '/usr/bin/git' instead of 'git').",
            });
        }

        // SK010-R04: Unrestricted shell interpreter allowed
        if is_shell_interpreter(cmd) {
            findings.push(Finding {
                rule_id: "SK010-R04",
                severity: Severity::Error,
                line: *line,
                message: format!(
                    "unrestricted shell interpreter '{cmd}' allowed in 'commands.allow'"
                ),
                remediation: "Remove shell interpreters ('sh', 'bash', 'zsh', etc.) from 'commands.allow' and list direct binary paths instead.",
            });
        }
    }
}

fn validate_network_and_limits(policy: &Policy, findings: &mut Vec<Finding>) {
    // SK010-R05: Open network in high risk tier (tier >= 3 with mode: open/any/full)
    let net_mode_lower = policy.network_mode.1.to_ascii_lowercase();
    let is_open_net = matches!(net_mode_lower.as_str(), "open" | "any" | "full" | "all");
    if is_open_net && policy.tier >= 3 {
        findings.push(Finding {
            rule_id: "SK010-R05",
            severity: Severity::Error,
            line: policy.network_mode.0,
            message: format!(
                "network mode '{}' is not allowed for high-risk tier {}",
                policy.network_mode.1, policy.tier
            ),
            remediation: "Set 'network.mode' to 'none' or 'allowlist' with explicit domains for tier 3 and tier 4.",
        });
    }

    // SK010-R06: Broad wildcard domain in network.allow_domains
    for (line, domain) in &policy.allowed_domains {
        if is_broad_wildcard_domain(domain) {
            findings.push(Finding {
                rule_id: "SK010-R06",
                severity: Severity::Error,
                line: *line,
                message: format!(
                    "domain pattern '{domain}' uses an overly broad wildcard"
                ),
                remediation: "Replace broad wildcards ('*', '*.com') with exact hostnames such as 'api.example.com'.",
            });
        }
    }

    // SK010-R07: Missing or zero time limit or output size limit
    let missing_timeout = match policy.timeout_seconds {
        None => true,
        Some((_, val)) => val == 0 || val > 86_400,
    };
    let missing_max_output = match policy.max_output_bytes {
        None => true,
        Some((_, val)) => val == 0 || val > 104_857_600,
    };
    if missing_timeout || missing_max_output {
        let mut reasons = Vec::new();
        if missing_timeout {
            reasons.push("timeout_seconds must be between 1 and 86400");
        }
        if missing_max_output {
            reasons.push("max_output_bytes must be between 1 and 104857600");
        }
        findings.push(Finding {
            rule_id: "SK010-R07",
            severity: Severity::Error,
            line: policy.limits_line,
            message: format!(
                "missing or unbounded execution limits: {}",
                reasons.join("; ")
            ),
            remediation: "Define positive 'limits.timeout_seconds' and 'limits.max_output_bytes' in policy.yaml.",
        });
    }

    // SK010-R08: Policy controls are weaker than the declared risk tier
    let mut tier_mismatches = Vec::new();
    if policy.tier == 1 && net_mode_lower != "none" {
        tier_mismatches.push("tier 1 requires 'network.mode: none'".to_string());
    }
    if policy.tier >= 2 && is_open_net {
        tier_mismatches.push(format!(
            "tier {} forbids unrestricted 'network.mode: {}'",
            policy.tier, policy.network_mode.1
        ));
    }
    if policy.tier == 4 {
        if net_mode_lower != "none" {
            tier_mismatches.push("tier 4 requires 'network.mode: none'".to_string());
        }
        if let Some((_, t)) = policy.timeout_seconds
            && t > 300
        {
            tier_mismatches.push(format!(
                "tier 4 requires 'timeout_seconds <= 300' (got {t})"
            ));
        }
    }
    if policy.allowed_paths.is_empty() {
        tier_mismatches.push("policy must declare at least one allowed workspace path".to_string());
    }
    if !tier_mismatches.is_empty() {
        findings.push(Finding {
            rule_id: "SK010-R08",
            severity: Severity::Error,
            line: policy.tier_line,
            message: format!(
                "policy controls are weaker than declared risk tier {}: {}",
                policy.tier,
                tier_mismatches.join("; ")
            ),
            remediation: "Tighten network, path, and timeout controls to match the declared risk tier or lower the task scope.",
        });
    }
}

/// Validates a parsed [`Policy`] against rules `SK010-R01` through `SK010-R08`.
#[must_use]
pub fn validate_policy(policy: &Policy, file_name: &str) -> ValidationReport {
    let mut findings = Vec::new();

    validate_paths(policy, &mut findings);
    validate_commands(policy, &mut findings);
    validate_network_and_limits(policy, &mut findings);

    // Stable deterministic sort by (line, rule_id, message)
    findings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });

    let recommendation = recommend_isolation(policy.tier).unwrap_or(IsolationRecommendation {
        tier: policy.tier,
        tier_name: "Unknown Tier",
        isolation_level: "Dedicated microVM",
        rationale: "Fallback strict isolation.",
    });

    ValidationReport {
        file: file_name.to_string(),
        tier: policy.tier,
        valid: findings.is_empty(),
        recommendation,
        findings,
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Formats a [`ValidationReport`] as deterministic JSON or Markdown.
#[must_use]
pub fn format_report(
    report: &ValidationReport,
    format: OutputFormat,
    include_explanation: bool,
) -> String {
    match format {
        OutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(out, "  \"file\": \"{}\",", json_escape(&report.file));
            let _ = writeln!(out, "  \"tier\": {},", report.tier);
            let _ = writeln!(out, "  \"valid\": {},", report.valid);
            out.push_str("  \"isolation\": {\n");
            let _ = writeln!(
                out,
                "    \"tier_name\": \"{}\",",
                json_escape(report.recommendation.tier_name)
            );
            let _ = writeln!(
                out,
                "    \"recommended_boundary\": \"{}\",",
                json_escape(report.recommendation.isolation_level)
            );
            let _ = writeln!(
                out,
                "    \"rationale\": \"{}\"",
                json_escape(report.recommendation.rationale)
            );
            out.push_str("  },\n");
            if report.findings.is_empty() {
                out.push_str("  \"findings\": []\n");
            } else {
                out.push_str("  \"findings\": [\n");
                for (idx, f) in report.findings.iter().enumerate() {
                    out.push_str("    {\n");
                    let _ = writeln!(out, "      \"rule_id\": \"{}\",", f.rule_id);
                    let _ = writeln!(out, "      \"severity\": \"{}\",", f.severity.as_str());
                    let _ = writeln!(out, "      \"line\": {},", f.line);
                    let _ = writeln!(out, "      \"message\": \"{}\",", json_escape(&f.message));
                    let _ = writeln!(
                        out,
                        "      \"remediation\": \"{}\"",
                        json_escape(f.remediation)
                    );
                    if idx + 1 == report.findings.len() {
                        out.push_str("    }\n");
                    } else {
                        out.push_str("    },\n");
                    }
                }
                out.push_str("  ]\n");
            }
            out.push_str("}\n");
            out
        }
        OutputFormat::Md => {
            let mut out = String::new();
            let status = if report.valid { "PASS" } else { "FAIL" };
            let _ = writeln!(out, "# Agent Sandbox Policy Report: `{}`\n", report.file);
            let _ = writeln!(out, "- **Status**: {status}");
            let _ = writeln!(
                out,
                "- **Declared Tier**: {} ({})",
                report.tier, report.recommendation.tier_name
            );
            let _ = writeln!(
                out,
                "- **Recommended Isolation**: {}\n",
                report.recommendation.isolation_level
            );
            if include_explanation {
                let _ = writeln!(out, "## Isolation Rationale\n");
                let _ = writeln!(out, "{}\n", report.recommendation.rationale);
            }
            let _ = writeln!(out, "## Findings ({})\n", report.findings.len());
            if report.findings.is_empty() {
                out.push_str("No policy violations detected.\n");
            } else {
                for f in &report.findings {
                    let _ = writeln!(
                        out,
                        "- `{}:{}` **{}** ({}): {}",
                        report.file,
                        f.line,
                        f.rule_id,
                        f.severity.as_str(),
                        f.message
                    );
                    if include_explanation {
                        let _ = writeln!(out, "  - *Fix*: {}", f.remediation);
                    }
                }
            }
            out
        }
    }
}

fn usage_text() -> &'static str {
    "Usage:\n  agent-sandbox-policy init --tier <1..4>\n  agent-sandbox-policy validate <policy.yaml> [--format json|md]\n  agent-sandbox-policy explain <policy.yaml> [--format json|md]\n"
}

fn cli_init(args: &[String]) -> (u8, String, String) {
    let mut tier: Option<u8> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                if i + 1 >= args.len() {
                    return (
                        2,
                        String::new(),
                        format!(
                            "{}\n",
                            Error::InvalidArgs("missing value for --tier".to_string())
                        ),
                    );
                }
                let Ok(parsed) = args[i + 1].parse::<u8>() else {
                    return (
                        2,
                        String::new(),
                        format!(
                            "{}\n",
                            Error::InvalidArgs(format!("invalid tier '{}'", args[i + 1]))
                        ),
                    );
                };
                tier = Some(parsed);
                i += 2;
            }
            other => {
                return (
                    2,
                    String::new(),
                    format!(
                        "{}\n",
                        Error::InvalidArgs(format!("unknown argument '{other}'"))
                    ),
                );
            }
        }
    }
    let Some(tier_val) = tier else {
        return (
            2,
            String::new(),
            format!(
                "{}\n",
                Error::InvalidArgs("missing required flag --tier <1..4>".to_string())
            ),
        );
    };
    match generate_template(tier_val) {
        Ok(yaml) => (0, yaml, String::new()),
        Err(e) => (2, String::new(), format!("{e}\n")),
    }
}

fn parse_validate_args(args: &[String]) -> Result<(OutputFormat, &str), Error> {
    let mut file_path: Option<&str> = None;
    let mut format = OutputFormat::Md;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                if i + 1 >= args.len() {
                    return Err(Error::InvalidArgs("missing value for --format".to_string()));
                }
                format = OutputFormat::parse(&args[i + 1])?;
                i += 2;
            }
            arg if arg.starts_with('-') => {
                return Err(Error::InvalidArgs(format!("unknown flag '{arg}'")));
            }
            path => {
                if file_path.is_some() {
                    return Err(Error::InvalidArgs(
                        "multiple policy files specified".to_string(),
                    ));
                }
                file_path = Some(path);
                i += 1;
            }
        }
    }
    let path_str =
        file_path.ok_or_else(|| Error::InvalidArgs("missing <policy.yaml> path".to_string()))?;
    Ok((format, path_str))
}

fn cli_validate_or_explain(args: &[String], include_explanation: bool) -> (u8, String, String) {
    let (format, path_str) = match parse_validate_args(args) {
        Ok(res) => res,
        Err(e) => return (2, String::new(), format!("{e}\n")),
    };
    let content = match read_bounded_file(Path::new(path_str)) {
        Ok(c) => c,
        Err(e) => return (2, String::new(), format!("{e}\n")),
    };
    let policy = match parse_policy(&content) {
        Ok(p) => p,
        Err(e) => return (2, String::new(), format!("{e}\n")),
    };
    let report = validate_policy(&policy, path_str);
    let rendered = format_report(&report, format, include_explanation);
    let code = u8::from(!report.valid);
    (code, rendered, String::new())
}

/// Runs the CLI command given a slice of command-line arguments (excluding `argv[0]`).
///
/// Returns `(exit_code, stdout, stderr)` where `exit_code` is:
/// - `0`: success / no findings
/// - `1`: validation findings detected
/// - `2`: usage or parse error
#[must_use]
pub fn run_cli(args: &[String]) -> (u8, String, String) {
    if args.is_empty() {
        return (2, String::new(), usage_text().to_string());
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => (0, usage_text().to_string(), String::new()),
        "init" => cli_init(args),
        "validate" => cli_validate_or_explain(args, false),
        "explain" => cli_validate_or_explain(args, true),
        other => (
            2,
            String::new(),
            format!(
                "{}\n",
                Error::InvalidArgs(format!("unknown command '{other}'"))
            ),
        ),
    }
}

fn read_bounded_file(path: &Path) -> Result<String, Error> {
    let metadata = fs::metadata(path).map_err(|e| Error::IoError(e.to_string()))?;
    if metadata.len() > MAX_POLICY_BYTES as u64 {
        let actual = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
        return Err(Error::InputTooLarge {
            actual,
            max: MAX_POLICY_BYTES,
        });
    }
    fs::read_to_string(path).map_err(|e| Error::IoError(e.to_string()))
}
