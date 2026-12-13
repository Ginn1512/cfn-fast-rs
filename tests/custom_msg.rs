//! `-z` custom rules whose line ends in `ERROR`/`WARN` with no message: cfn-lint splits on the level and gets "",
//! then `error_message or "<default>"` prints the default ("Must equal check failed", ...). tests/custom_msg/t.out
//! is cfn-lint 1.61.0's own output (found by the 09/12 competitor trial: cfnrs printed an empty message).
use std::process::Command;

#[test]
fn custom_rule_default_messages() {
    let dir = format!("{}/tests/custom_msg", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).args(["-f", "parseable", "-z", "cr2.txt", "t.yaml"]).output().unwrap();
    let want = std::fs::read_to_string(format!("{dir}/t.out")).unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
}
