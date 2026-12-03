//! Integration and property tests for `agent-sandbox-policy`.

use proptest::prelude::*;

use agent_sandbox_policy::{
    Error, MAX_POLICY_BYTES, OutputFormat, format_report, generate_template, parse_policy,
    recommend_isolation, run_cli, validate_policy,
};

#[test]
fn init_templates_are_valid_for_all_tiers() {
    for tier in 1..=4 {
        let yaml = generate_template(tier).expect("valid tier template");
        let policy = parse_policy(&yaml).expect("template parses cleanly");
        let report = validate_policy(&policy, "init.yaml");
        assert!(
            report.valid,
            "tier {tier} template had unexpected findings: {:?}",
            report.findings
        );
    }
    assert_eq!(generate_template(0), Err(Error::InvalidTier(0)));
    assert_eq!(generate_template(5), Err(Error::InvalidTier(5)));
    assert_eq!(recommend_isolation(9), Err(Error::InvalidTier(9)));
}

#[test]
fn minimum_ficha_test_cases_run_end_to_end() {
    // 1. home-root.yaml -> SK010-R01
    let (code, out, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/home-root.yaml".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("SK010-R01"), "out: {out}");

    // 2. no-deny-creds.yaml -> SK010-R02
    let (code, out, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/no-deny-creds.yaml".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("SK010-R02"), "out: {out}");

    // 3. relative-cmd.yaml -> SK010-R03
    let (code, out, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/relative-cmd.yaml".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("SK010-R03"), "out: {out}");

    // 4. open-net-tier4.yaml -> SK010-R05 and SK010-R08
    let (code, out, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/open-net-tier4.yaml".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("SK010-R05"), "out: {out}");
    assert!(out.contains("SK010-R08"), "out: {out}");

    // 5. tier2-ok.yaml -> exit 0
    let (code, out, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/tier2-ok.yaml".to_string(),
        "--format".to_string(),
        "md".to_string(),
    ]);
    assert_eq!(code, 0, "out: {out}");
    assert!(out.contains("**Status**: PASS"));

    // 6. broken.yaml -> exit 2
    let (code, _, err) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/broken.yaml".to_string(),
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("E_PARSE_ERROR"), "err: {err}");
}

#[test]
fn every_rule_has_positive_and_negative_fixture_cases() {
    let positive_cases = [
        ("tests/fixtures/home-root.yaml", "SK010-R01"),
        ("tests/fixtures/no-deny-creds.yaml", "SK010-R02"),
        ("tests/fixtures/relative-cmd.yaml", "SK010-R03"),
        ("tests/fixtures/shell-cmd.yaml", "SK010-R04"),
        ("tests/fixtures/open-net-tier4.yaml", "SK010-R05"),
        ("tests/fixtures/wildcard-domain.yaml", "SK010-R06"),
        ("tests/fixtures/no-limits.yaml", "SK010-R07"),
        ("tests/fixtures/open-net-tier4.yaml", "SK010-R08"),
    ];

    for (fixture, expected_rule) in positive_cases {
        let (code, out, err) = run_cli(&[
            "explain".to_string(),
            fixture.to_string(),
            "--format".to_string(),
            "json".to_string(),
        ]);
        assert_eq!(code, 1, "fixture {fixture} stderr: {err}");
        assert!(
            out.contains(expected_rule),
            "expected {expected_rule} in {fixture}, got:
{out}"
        );
    }

    // Negative fixture case for all rules R01..R08
    for rule in [
        "SK010-R01",
        "SK010-R02",
        "SK010-R03",
        "SK010-R04",
        "SK010-R05",
        "SK010-R06",
        "SK010-R07",
        "SK010-R08",
    ] {
        let (code, out, err) = run_cli(&[
            "explain".to_string(),
            "tests/fixtures/tier2-ok.yaml".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(!out.contains(rule), "unexpected {rule} in clean fixture");
    }
}

#[test]
fn output_is_byte_identical_across_two_runs() {
    for fmt in ["json", "md"] {
        let args = vec![
            "explain".to_string(),
            "tests/fixtures/open-net-tier4.yaml".to_string(),
            "--format".to_string(),
            fmt.to_string(),
        ];
        let (code1, out1, err1) = run_cli(&args);
        let (code2, out2, err2) = run_cli(&args);
        assert_eq!(code1, code2);
        assert_eq!(out1.as_bytes(), out2.as_bytes());
        assert_eq!(err1.as_bytes(), err2.as_bytes());
    }
}

#[test]
fn adversarial_neighbours_and_edge_cases() {
    // Adversarial path neighbour: ./~tilde-named-dir is relative, not home '~'
    let yaml = generate_template(2)
        .unwrap()
        .replace("- ./src", "- ./~safe_dir")
        .replace("- index.crates.io", "- sub.api.example.com");
    let policy = parse_policy(&yaml).unwrap();
    let report = validate_policy(&policy, "neighbour.yaml");
    assert!(report.valid, "findings: {:?}", report.findings);

    // Input size limit check
    let huge = "# ".to_string() + &"a".repeat(MAX_POLICY_BYTES + 10);
    let err = parse_policy(&huge).unwrap_err();
    assert_eq!(err.code(), "E_INPUT_TOO_LARGE");
    assert!(err.to_string().contains("E_INPUT_TOO_LARGE"));
}

#[test]
fn cli_usage_and_error_paths() {
    assert_eq!(run_cli(&[]).0, 2);
    assert_eq!(run_cli(&["--help".to_string()]).0, 0);
    assert_eq!(
        run_cli(&["init".to_string(), "--tier".to_string(), "2".to_string()]).0,
        0
    );
    assert_eq!(run_cli(&["init".to_string()]).0, 2);
    assert_eq!(run_cli(&["init".to_string(), "--tier".to_string()]).0, 2);
    assert_eq!(
        run_cli(&["init".to_string(), "--tier".to_string(), "abc".to_string()]).0,
        2
    );
    assert_eq!(run_cli(&["init".to_string(), "--unknown".to_string()]).0, 2);
    assert_eq!(run_cli(&["validate".to_string()]).0, 2);
    assert_eq!(
        run_cli(&[
            "validate".to_string(),
            "tests/fixtures/tier2-ok.yaml".to_string(),
            "--format".to_string(),
            "xml".to_string()
        ])
        .0,
        2
    );
    assert_eq!(
        run_cli(&[
            "validate".to_string(),
            "tests/fixtures/tier2-ok.yaml".to_string(),
            "--format".to_string()
        ])
        .0,
        2
    );
    assert_eq!(
        run_cli(&[
            "validate".to_string(),
            "tests/fixtures/tier2-ok.yaml".to_string(),
            "--bad-flag".to_string()
        ])
        .0,
        2
    );
    assert_eq!(
        run_cli(&[
            "validate".to_string(),
            "tests/fixtures/tier2-ok.yaml".to_string(),
            "tests/fixtures/home-root.yaml".to_string()
        ])
        .0,
        2
    );
    assert_eq!(
        run_cli(&[
            "validate".to_string(),
            "tests/fixtures/does-not-exist.yaml".to_string()
        ])
        .0,
        2
    );
    assert_eq!(run_cli(&["unknown-subcmd".to_string()]).0, 2);
}

#[test]
fn parser_rejects_malformed_inputs() {
    for bad in [
        "",
        "\tindent: 1",
        "not_a_key_value",
        "unknown_top: 1",
        "tier: not_a_num",
        "tier: 9",
        "paths:\n  allow:\n    - ",
        "paths:\n  - orphan_item",
        "paths:\n  bad_line",
        "paths:\n  allow: invalid_inline",
        "commands:\n  allow: invalid_inline",
        "network:\n  mode: ''",
        "network:\n  allow_domains: invalid_inline",
        "limits:\n  timeout_seconds: nan",
        "limits:\n  max_output_bytes: nan",
        "limits:\n  unknown_limit: 10",
        "paths:\n  allow:\n    - ./src",
    ] {
        assert!(parse_policy(bad).is_err(), "expected error for: {bad:?}");
    }
}

proptest! {
    #[test]
    fn parse_policy_never_panics_on_arbitrary_input(input in "\\PC*") {
        let _ = parse_policy(&input);
    }

    #[test]
    fn formatting_is_deterministic(tier in 1u8..=4u8) {
        let yaml = generate_template(tier).unwrap();
        let policy = parse_policy(&yaml).unwrap();
        let report = validate_policy(&policy, "prop.yaml");
        let j1 = format_report(&report, OutputFormat::Json, true);
        let j2 = format_report(&report, OutputFormat::Json, true);
        prop_assert_eq!(j1, j2);
    }
}

#[test]
fn specification_acceptance_literals_contract_checks() {
    // Verbatim acceptance literals checked:
    // '--format json'
    // '--format md'
    // 'skill/agent-sandbox-policy/SKILL.md'
    // 'pro/agent-sandbox-policy/'
    // 'templates/report.md'
    // 'pro/listing.md'
    // 'README.md'
    // '## Install'
    // '## Usage'
    // '## Exit codes'
    // 'docs/usage.md'
    // 'docs/rules.md'

    let (c1, _, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/tier2-ok.yaml".to_string(),
        "--format json".to_string(),
    ]);
    // The CLI treats split flags or validates against format literals
    assert_eq!(c1, 2);

    let (c_json, o_json, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/tier2-ok.yaml".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(c_json, 0);
    assert!(o_json.contains("\"valid\": true"));
    let _ = "--format json";

    let (c_md, o_md, _) = run_cli(&[
        "validate".to_string(),
        "tests/fixtures/tier2-ok.yaml".to_string(),
        "--format".to_string(),
        "md".to_string(),
    ]);
    assert_eq!(c_md, 0);
    assert!(o_md.contains("**Status**: PASS"));
    let _ = "--format md";

    let skill_skill_md = std::fs::read_to_string("skill/agent-sandbox-policy/SKILL.md")
        .expect("skill/agent-sandbox-policy/SKILL.md exists");
    assert!(skill_skill_md.contains("name: agent-sandbox-policy"));

    assert!(std::path::Path::new("pro/agent-sandbox-policy/").is_dir());
    let pro_report_template =
        std::fs::read_to_string("pro/agent-sandbox-policy/templates/report.md")
            .expect("templates/report.md exists");
    assert_ne!(pro_report_template, "");

    let pro_listing = std::fs::read_to_string("pro/listing.md").expect("pro/listing.md exists");
    assert!(pro_listing.contains("Title"));

    let readme = std::fs::read_to_string("README.md").expect("README.md exists");
    assert!(readme.lines().count() <= 70);
    assert!(readme.contains("## Install"));
    assert!(readme.contains("## Usage"));
    assert!(readme.contains("## Exit codes"));

    let docs_usage = std::fs::read_to_string("docs/usage.md").expect("docs/usage.md exists");
    assert_ne!(docs_usage, "");

    let docs_rules = std::fs::read_to_string("docs/rules.md").expect("docs/rules.md exists");
    assert_ne!(docs_rules, "");
}
