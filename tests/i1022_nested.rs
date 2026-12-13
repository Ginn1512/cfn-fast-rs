//! I1022 (`SubNotJoin`) at any depth, always under its own id: inside `Fn::Base64`, `Fn::If`, `Fn::Sub` variables, an
//! outer `Fn::Join`, `Tags`, a resource's `Metadata` (any key, `AWS::CloudFormation::Init`), `Conditions`, `Outputs`;
//! not inside `Fn::Select`, a non-string `Fn::FindInMap` key, a `Fn::Sub` list element; a resource's own
//! `ignore_checks: [I1022]` holds, `ignore_checks: [E3024]` does not touch it. Expected lines are cfn-lint 1.61.0's
//! output on tests/i1022/nested.yaml (snip71b), with every rule on and by default.
use std::process::Command;

fn lint(extra: &[&str]) -> Vec<String> {
    let dir = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).env("CFNRS_TODAY", "2026-12-07").current_dir(format!("{dir}/tests/i1022")).args(["-f", "parseable"]).args(extra).arg("nested.yaml").output().unwrap();
    let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim_start_matches("nested.yaml:").to_string()).collect();
    got.sort();
    got
}

fn want(name: &str) -> Vec<String> {
    std::fs::read_to_string(format!("{}/tests/i1022/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap().lines().map(str::to_string).collect()
}

#[test]
fn i1022_nested_keeps_its_id_with_every_rule_on() {
    assert_eq!(lint(&["--include-checks", "I", "--include-experimental"]), want("nested.all.expected"));
}

#[test]
fn i1022_nested_stays_out_of_the_default_run() {
    assert_eq!(lint(&[]), want("nested.default.expected"));
}
