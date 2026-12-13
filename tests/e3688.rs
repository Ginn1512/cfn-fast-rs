//! E3688 on `SecurityGroupIngress/*` items: `^(?i)(icmp|1)$` needs the inline flag (`tests/e3688/sg.out` is cfn-lint
//! 1.61.0's output, an isolated user, PYTHONHASHSEED=0).
use std::process::Command;

#[test]
fn e3688_matches_cfn_lint() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e3688");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable", "sg.yaml"]).current_dir(&dir).env("CFNRS_TODAY", "2026-12-07").output().unwrap();
    let want = std::fs::read_to_string(dir.join("sg.out")).unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
}
