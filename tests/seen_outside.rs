//! Differences found on templates outside the recorded corpus (aws-samples/serverless-patterns @ d6b7ed3, 526 files,
//! 23/12/2026), cut down to files linted in one run:
//! ends_in_block.yaml: the text ends inside a block scalar with no line break after it. libyaml-safer panicked, which
//! ended the process and lost the findings of every other file.
//! sam.yaml: cfn-lint 1.64 lints a SAM template as written, so W2501 applies; `GetAtt` on AWS::Serverless::WebFunction
//! reads AWS::Lambda::WebFunction; W3002 is silent under the serverless transform.
//! sam_gates.yaml: more rules that were still off for SAM templates (E2530, E3019, E3026), and W3045 under `Fn::If`.
//! all.out is what cfn-lint 1.64.0 printed, `-f parseable`, PYTHONHASHSEED=0, `env -i`.
use std::process::Command;

#[test]
fn templates_from_outside_the_corpus_match_cfn_lint() {
    let dir = format!("{}/tests/seen_outside", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
        .current_dir(&dir)
        .env_clear()
        .args(["-f", "parseable", "--", "ends_in_block.yaml", "sam.yaml", "sam_gates.yaml"])
        .output()
        .unwrap();
    // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
    let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
    let want: Vec<String> = std::fs::read_to_string(format!("{dir}/all.out")).unwrap().lines().map(str::to_string).collect();
    assert_eq!(got, want);
}
