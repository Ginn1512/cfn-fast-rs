//! E3039 `AttributeMismatch` under any `Transform`: cfn-lint has no transform gate on it, so it runs with a macro,
//! `AWS::Include`, `[]` or a mapping as `Transform` too, and with AWS::LanguageExtensions on the expanded template: a
//! table made by `Fn::ForEach` gets one line per copy (its name in the message), each `Fn::If` scenario counts, and
//! a `KeySchema` item that is not a mapping crashes the rule (E0002, from the mutation check: corpus/mut/011028.json).
//! cfnrs left the rule out for every transform but the serverless one.
//! tests/e3039_langext/<file>.out is what cfn-lint 1.63.0 printed, `-f parseable`, PYTHONHASHSEED=0, `env -i`; it
//! exited 2 on each.
use std::process::Command;

#[test]
fn e3039_under_any_transform_matches_cfn_lint() {
    let dir = format!("{}/tests/e3039_langext", env!("CARGO_MANIFEST_DIR"));
    let files = ["crash", "crash_foreach", "tables", "tables_sam", "transform1", "transform2", "transform3", "transform4", "transform5", "transform6", "transform7"];
    for file in files {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).env_clear().args(["-f", "parseable", "--", &format!("{file}.yaml")]).output().unwrap();
        // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{file}.out")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(got, want, "{file}.yaml");
        assert_eq!(out.status.code(), Some(2), "{file}.yaml exit code");
    }
}
