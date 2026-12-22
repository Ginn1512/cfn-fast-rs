//! Values that reach a property through functions, as people write them: parameters with defaults and allowed values,
//! `Fn::FindInMap` by region or parameter, `Fn::Select`, `Fn::Split`, `Fn::Join`, `Fn::Sub` and `Fn::ToJsonString`, with
//! and without conditions and the language extensions (`scripts/gen_values.py`). cfnrs 0.2.2 printed lines cfn-lint does
//! not, or left lines out, on every one of these. `<file>.out` is cfn-lint 1.64.0's output (`-f parseable`).
use std::process::Command;

#[test]
fn values_through_functions_match_cfn_lint() {
    let dir = format!("{}/tests/values", env!("CARGO_MANIFEST_DIR"));
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let file = path.file_name().unwrap().to_str().unwrap().to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).env_clear().args(["-f", "parseable", "--", &file]).output().unwrap();
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let want: Vec<String> = std::fs::read_to_string(path.with_extension("out")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(got, want, "{file}");
        seen += 1;
    }
    assert!(seen >= 20, "{seen} templates");
}
