//! E3733 (`ReplicationGroupConfigurationEndPoint`, cfn-lint 1.63): `Fn::GetAtt` of `ConfigurationEndPoint.*` on a
//! replication group that is cluster mode disabled in every scenario. `tests/e3733/rg.out` holds cfn-lint 1.63.0's E3733
//! lines on the same files (an isolated user, PYTHONHASHSEED=0): twelve groups (cluster mode, parameter groups, shard
//! counts written as text, `Fn::If`, snapshots) and the YAML short form, whose finding falls back to the key above.
use std::process::Command;

#[test]
fn e3733_matches_cfn_lint() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e3733");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable", "rg.json", "rg.yaml"]).current_dir(&dir).output().unwrap();
    let got: String = String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.contains(":E3733:")).map(|l| format!("{l}\n")).collect();
    assert_eq!(got, std::fs::read_to_string(dir.join("rg.out")).unwrap());
}
