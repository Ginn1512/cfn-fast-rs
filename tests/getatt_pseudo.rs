//! `Fn::GetAtt` whose resource name is a `Ref` to a pseudo parameter under `AWS::LanguageExtensions`: cfn-lint 1.61.0
//! resolves it (`_resolve_getatt`, one value per region for the regional ones) and fails the resource enum "when
//! {'Ref': ...} is resolved" under the calling rule (E1010, E3024 in Tags, E6101 in Outputs). tests/getatt_pseudo/<x>.out
//! is what cfn-lint printed for <x>.yaml (`-f parseable`, PYTHONHASHSEED=0), <x>2.out with `-r us-east-1 cn-north-1`.
//! cfnrs must print every line of it except the known gaps (a value under `Fn::If` or a resource `Condition` that
//! compares `AWS::Region`), and nothing else.
use std::process::Command;

#[test]
fn getatt_pseudo_ref_matches_cfn_lint() {
    let dir = format!("{}/tests/getatt_pseudo", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let gaps = [":13:35:13:", ":19:27:19:"];
    let mut resolved = 0;
    for x in ["a", "b", "c"] {
        for (suffix, regions) in [("", &[][..]), ("2", &["-r", "us-east-1", "cn-north-1"][..])] {
            let out = Command::new(bin).current_dir(&dir).args(["-f", "parseable"]).args(regions).args(["--", &format!("{x}.yaml")]).output().unwrap();
            let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
            let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{x}{suffix}.out")).unwrap().lines().map(str::to_string).collect();
            for l in &want {
                if x == "b" && gaps.iter().any(|g| l.contains(g)) {
                    assert!(!got.contains(l), "{x}{suffix}: gap now printed, update the test: {l}");
                    continue;
                }
                assert!(got.contains(l), "{x}{suffix}: missing {l}");
                resolved += usize::from(l.ends_with("is resolved"));
            }
            for l in &got {
                assert!(want.contains(l), "{x}{suffix}: extra {l}");
            }
        }
    }
    assert!(resolved >= 20, "{resolved}");
}
