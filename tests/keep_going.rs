//! `--keep-going` (cfnrs only): a template whose `Metadata: cfn-lint: config: regions` names a region cfn-lint does not
//! know stops cfn-lint's whole run (exit 32, no findings at all); with the flag that template is skipped with the same
//! error line and the others are still linted, exit code with 32 added. Without the flag cfnrs stops like cfn-lint.
use std::process::Command;

fn run(args: &[&str]) -> (String, String, i32) {
    let dir = format!("{}/tests/keep_going", env!("CARGO_MANIFEST_DIR"));
    let o = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(args).output().unwrap();
    (String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into(), o.status.code().unwrap_or(-1))
}

#[test]
fn keep_going_skips_only_the_bad_template() {
    let want = std::fs::read_to_string(format!("{}/tests/keep_going/good.out", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let (out, err, code) = run(&["-f", "parseable", "good.yaml", "bad.yaml"]);
    assert_eq!((out.as_str(), code), ("", 32), "as cfn-lint: one bad file stops the run");
    assert!(err.contains("Regions ['us-east-1a'] are unsupported"));
    let (out, err, code) = run(&["--keep-going", "-f", "parseable", "bad.yaml", "good.yaml"]);
    assert_eq!(out, want);
    assert_eq!(code, 2 | 32);
    assert!(err.contains("are unsupported") && err.contains("Skipped bad.yaml (--keep-going)"));
    // after `--` it is a file name, not the flag
    let (_, _, code) = run(&["-f", "parseable", "--", "--keep-going"]);
    assert_ne!(code, 2 | 32);
}
