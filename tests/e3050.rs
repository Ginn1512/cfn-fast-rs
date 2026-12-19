//! E3050 `RefWithPath`: a CodeBuild `ServiceRole` that is a `Ref` to an IAM role whose `Path` is not "/". cfn-lint
//! takes any truthy `Path` that is not "/" (`if not iam_path` then `!= "/"`), a function or a number included, and
//! shows it with Python's `str()` (corpus/mut/005679.json: `{"Fn::Cidr": [...]}`). paths.yaml and paths.json hold 17
//! values of `Path`; <file>.out (`_json.out` for .json) is what cfn-lint 1.63.0 printed, `-f parseable`,
//! PYTHONHASHSEED=0, `env -i`, exit code 6 for both.
use std::process::Command;

#[test]
fn e3050_matches_cfn_lint() {
    let dir = format!("{}/tests/e3050", env!("CARGO_MANIFEST_DIR"));
    for (file, out_name) in [("paths.yaml", "paths.out"), ("paths.json", "paths_json.out")] {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).env_clear().args(["-f", "parseable", "--", file]).output().unwrap();
        // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{out_name}")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(got, want, "{file}");
        assert_eq!(out.status.code(), Some(6), "{file} exit code");
    }
}
