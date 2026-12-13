//! Lines the PC batch (seed 201, cfn-lint 1.61.0) showed as extra, cut down to one template each: every
//! tests/pc201_68/<name>.yaml is compared with <name>.out, what cfn-lint 1.61.0 printed for it (snip68),
//! kept to the rules this build implements, less the lines of <name>.hut (cfn-lint's line that this build knowingly leaves
//! out rather than print a wrong one).
use std::process::Command;

#[test]
fn pc201_68_templates_match_cfn_lint() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let mut names: Vec<_> = std::fs::read_dir(format!("{dir}/tests/pc201_68")).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()?.strip_suffix(".yaml").map(String::from)).collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let f = format!("{dir}/tests/pc201_68/{name}.yaml");
        let out = Command::new(bin).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", &f]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
        let mut got: Vec<&str> = text.lines().collect();
        got.sort();
        let want = std::fs::read_to_string(format!("{dir}/tests/pc201_68/{name}.out")).unwrap();
        let hut = std::fs::read_to_string(format!("{dir}/tests/pc201_68/{name}.hut")).unwrap_or_default();
        let mut want: Vec<&str> = want.lines().filter(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r)) && !hut.lines().any(|h| h == *l)).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
    }
}
