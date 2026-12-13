//! `--extra-rules`: cfnrs's own checks (src/rules_extra.rs) stay out of the default output, which is cfn-lint's (cfn-lint
//! 1.61.0 prints nothing for tests/extra_rules/x.yaml), and come with the flag under their W91xx ids, filtered like any rule.
use std::process::Command;

fn run(args: &[&str]) -> (String, i32) {
    let dir = format!("{}/tests/extra_rules", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(args).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1))
}

#[test]
fn extra_rules_only_with_the_flag() {
    assert_eq!(run(&["-f", "parseable", "x.yaml"]), (String::new(), 0));
    let (out, code) = run(&["--extra-rules", "-f", "parseable", "x.yaml"]);
    let ids: Vec<&str> = out.lines().map(|l| l.split(':').nth(5).unwrap()).collect();
    assert_eq!(ids, ["W9102", "W9106", "W9101"]);
    assert_eq!(code, 4);
    let (out, _) = run(&["--extra-rules", "-i", "W9101", "-f", "parseable", "x.yaml"]);
    assert!(!out.contains("W9101") && out.contains("W9106"));
    let (list, _) = run(&["--extra-rules", "--list-rules"]);
    assert!(list.contains("W9101: Security group open to the internet on a sensitive port"));
    let (list, _) = run(&["--list-rules"]);
    assert!(!list.contains("W9101"));
}
