//! E1030 (`Fn::Length`), E1031 (`Fn::ToJsonString`) without the language extensions, E3028 (resource `Metadata`) and
//! E3009 (`AWS::CloudFormation::Init`): every such line cfn-lint 1.61.0 prints for tests/ngach64/lang.yaml
//! (snip64): Conditions, Metadata at any depth, `Ref` of a function, Tags, Outputs.
use std::process::Command;

#[test]
fn language_extension_functions_and_resource_metadata() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let f = format!("{dir}/tests/ngach64/lang.yaml");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable", &f]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
    let mut got: Vec<&str> = text.lines().filter(|l| [":E1030:", ":E1031:", ":E3028:", ":E3009:"].iter().any(|r| l.contains(r))).collect();
    got.sort();
    let want = std::fs::read_to_string(format!("{dir}/tests/ngach64/lang.expected")).unwrap();
    assert_eq!(got, want.lines().collect::<Vec<_>>());
}
