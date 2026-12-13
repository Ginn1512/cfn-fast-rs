//! E0002 lines of the PC batches (cfn-lint 1.61.0: "Unknown exception while processing rule X"), cut down to small templates: every
//! tests/e0002_75/<name>.json|yaml is compared with <name>.out, what cfn-lint 1.61.0 printed for it (snip75,
//! PYTHONHASHSEED=0), kept to the rules this build implements.
use std::process::Command;

#[test]
fn e0002_75_templates_match_cfn_lint() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let mut names: Vec<_> = std::fs::read_dir(format!("{dir}/tests/e0002_75")).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".json") || n.ends_with(".yaml")).collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let f = format!("{dir}/tests/e0002_75/{name}");
        let stem = &name[..name.len() - 5];
        let out = Command::new(bin).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", &f]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
        let mut got: Vec<&str> = text.lines().collect();
        got.sort();
        let want = std::fs::read_to_string(format!("{dir}/tests/e0002_75/{stem}.out")).unwrap();
        let mut want: Vec<&str> = want.lines().filter(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r))).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
    }
}
