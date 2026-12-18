//! `--hints` on a template a newcomer might write: the default output is cfn-lint 1.63.0's, recorded in
//! tests/hints/newcomer.cfn-lint.txt; with the flag every finding there gets a plain-words note, and nothing else changes.
use std::process::Command;

fn run(args: &[&str]) -> (String, i32) {
    let dir = format!("{}/tests/hints", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(args).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1))
}

#[test]
fn default_output_is_cfn_lint_s() {
    let want = std::fs::read_to_string(format!("{}/tests/hints/newcomer.cfn-lint.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
    assert_eq!(run(&["-f", "parseable", "newcomer.yaml"]), (want, 2));
}

#[test]
fn hints_explain_yaml_booleans_and_missing_names() {
    let (out, code) = run(&["--hints", "-f", "parseable", "newcomer.yaml"]);
    assert_eq!(code, 2);
    let notes: Vec<&str> = out.lines().map(|l| l.split_once(" (").map_or("", |(_, n)| n)).collect();
    assert_eq!(
        notes,
        [
            "YAML reads the unquoted On as true; did you mean 'Enabled'?)",
            "YAML reads the unquoted yes as true; did you mean 'Enabled'?)",
            "no resource named 'MissingRole' in this template)",
            "YAML reads the unquoted Off as false; none of these words is a boolean)",
            "no parameter or resource named 'NotThere' in this template)",
            "did you mean true?)",
        ]
    );
}

#[test]
fn help_stays_cfn_lint_s_for_scripts() {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).arg("--help").output().unwrap();
    let help = std::fs::read_to_string(format!("{}/data/help.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), help);
    // the lines about cfnrs's own options go to a terminal only
    assert!(out.stderr.is_empty());
}
