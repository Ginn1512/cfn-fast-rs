//! Findings cfnrs left out until 0.2.3 because no template of the corpus showed them: E6103 under the SAM transform, and
//! the json `Path` of W1019 and W1020 in the two-item form of `Fn::Sub` (`[1, key, 'Fn::Sub']`, `[0, 'Fn::Sub']`).
//! `<file>.out` and `<file>.json.out` are cfn-lint 1.64.0's own output.
use std::process::Command;

#[test]
fn text_and_json_match_cfn_lint() {
    for (dir, file, code) in [("e6102", "names", 6), ("e6103", "sam", 2), ("w1019", "two_items", 4)] {
        let dir = format!("{}/tests/{dir}", env!("CARGO_MANIFEST_DIR"));
        for (format, ext) in [("parseable", "out"), ("json", "json.out")] {
            let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).env_clear().args(["-f", format, "--", &format!("{file}.yaml")]).output().unwrap();
            // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
            let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
            let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{file}.{ext}")).unwrap().lines().map(str::to_string).collect();
            assert_eq!(got, want, "{file}.yaml -f {format}");
            assert_eq!(out.status.code(), Some(code), "{file}.yaml exit code");
        }
    }
}
