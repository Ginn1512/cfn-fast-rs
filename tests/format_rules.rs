//! E1040 (`GetAttFormat`) and E1041 (`RefFormat`): every E104x line cfn-lint 1.61.0 prints for tests/ngach61/format.yaml
//! (custom resource and `Fn::If` VpcId left silent by cfn-lint too; W3694 is the corpus case).
use std::process::Command;

#[test]
fn getatt_and_ref_formats() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let f = format!("{dir}/tests/ngach61/format.yaml");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable", &f]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
    let got: Vec<&str> = text.lines().filter(|l| l.contains(":E1040:") || l.contains(":E1041:")).collect();
    let want = std::fs::read_to_string(format!("{dir}/tests/ngach61/format.expected")).unwrap();
    assert_eq!(got, want.lines().collect::<Vec<_>>());
}
