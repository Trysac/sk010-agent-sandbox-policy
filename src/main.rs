//! CLI entry point for `agent-sandbox-policy`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, stdout, stderr) = agent_sandbox_policy::run_cli(&args);
    if !stdout.is_empty() {
        print!("{stdout}");
    }
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }
    ExitCode::from(code)
}
