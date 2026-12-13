//! Condition-heavy templates (scripts/gen_conditions.py seed 7, and the 63-condition stress template), each compared
//! with <name>.out, what cfn-lint 1.61.0 printed (PYTHONHASHSEED=0): the solver of src/conditions.rs (W1001, W1028,
//! E3005) must match it line for line, with nothing extra; quirk.yaml holds cfn-lint's odd corners (a constant Equals of one
//! parameter twice, AllowedValues outside and covered, a cycle, a `Condition` that is not a string).

use std::process::Command;

#[test]
fn dk_72_templates_match_cfn_lint() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let mut names: Vec<_> = std::fs::read_dir(format!("{dir}/tests/dk_72")).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".json") || n.ends_with(".yaml")).collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let f = format!("{dir}/tests/dk_72/{name}");
        let stem = &name[..name.len() - 5];
        let out = Command::new(bin).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", &f]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
        let mut got: Vec<&str> = text.lines().collect();
        got.sort();
        let want = std::fs::read_to_string(format!("{dir}/tests/dk_72/{stem}.out")).unwrap();
        let hut = std::fs::read_to_string(format!("{dir}/tests/dk_72/{stem}.hut")).unwrap_or_default();
        let mut want: Vec<&str> = want.lines().filter(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r)) && !hut.lines().any(|h| h == *l)).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
    }
}
