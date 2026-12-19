//! A `Ref` whose value is another `Ref` (`{"Ref": {"Ref": "X"}}`, what a one-edit mistake makes of a `Ref` to a loop
//! variable): cfn-lint 1.63.0 checks the inner one as a `Ref` (E1020 on its name), with or without
//! AWS::LanguageExtensions, inside `Fn::ForEach` too; an inner `{"Ref": null}` is read as `{}`, a plain object, both
//! errors on the outer key (JSON too). in_functions.yaml: a nested `Ref` as an argument of Fn::Join, Fn::FindInMap,
//! Fn::Sub, Fn::Select, Fn::Base64 and Fn::If, and a `Ref` to the loop variable in Fn::ForEach. Not followed yet: a
//! nested `Ref` as the first argument of Fn::GetAtt (cfn-lint reports its name; cfnrs misses that line).
//! tests/ref_in_ref/<file>.out (`_json.out` for .json) is what cfn-lint printed, `-f parseable`, PYTHONHASHSEED=0,
//! `env -i`. Found by the mutation check (corpus/mut/007941.json).
use std::process::Command;

#[test]
fn ref_in_ref_matches_cfn_lint() {
    let dir = format!("{}/tests/ref_in_ref", env!("CARGO_MANIFEST_DIR"));
    for file in ["plain.yaml", "langext.yaml", "foreach.yaml", "null.yaml", "null.json", "in_functions.yaml"] {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
            .current_dir(&dir)
            .env_clear()
            .args(["-f", "parseable", "--", file])
            .output()
            .unwrap();
        // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let out_name = file.replace(".yaml", ".out").replace(".json", "_json.out");
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{out_name}")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(got, want, "{file}");
    }
}
