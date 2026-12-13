//! Group keywords per `Fn::If` scenario (`Conditions.evolve_from_instance`): every line cfn-lint 1.61.0 prints for
//! tests/ngach65/scen.yaml (snip65): conditions pinned by a resource `Condition` or an enclosing
//! `Fn::If`, `AllowedValues` covering both Equals, a condition not in the template (its `Fn::If` stays as written),
//! `if`/`then` on a resolved value (E3715), `maxItems`/`uniqueItems` on a resolved list.
use std::process::Command;

#[test]
fn group_keywords_run_once_per_condition_scenario() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let f = format!("{dir}/tests/ngach65/scen.yaml");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", &f]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
    let mut got: Vec<&str> = text.lines().collect();
    got.sort();
    let want = std::fs::read_to_string(format!("{dir}/tests/ngach65/scen.expected")).unwrap();
    assert_eq!(got, want.lines().collect::<Vec<_>>());
}
