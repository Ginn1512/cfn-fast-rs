//! E6102 `Outputs/*/Export/Name` must be a string. An object or a list that is no function fails that whatever it
//! holds, a `Ref` or an `Fn::Sub` inside included (a slip such as `{"Fn::Join ": ...}` with a trailing space, from
//! the mutation check: corpus/mut/000311.json). A function there is checked by cfn-lint against no resources, which
//! cfnrs does not follow yet: it stays silent on those (functions.yaml: those where cfn-lint prints nothing too, and
//! `Fn::GetStackOutput` and the condition functions, which are plain objects there). tests/e6102/<file>.out is what cfn-lint 1.63.0 printed,
//! `-f parseable`, PYTHONHASHSEED=0, `env -i`.
use std::process::Command;

#[test]
fn e6102_matches_cfn_lint() {
    let dir = format!("{}/tests/e6102", env!("CARGO_MANIFEST_DIR"));
    // (file, cfn-lint's exit code)
    for (file, code) in [("plain", 2), ("holds_function", 2), ("functions", 6)] {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
            .current_dir(&dir)
            .env_clear()
            .args(["-f", "parseable", "--", &format!("{file}.yaml")])
            .output()
            .unwrap();
        // by lines: on Windows each line ends in \r\n, as cfn-lint's do there
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{file}.out")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(got, want, "{file}.yaml");
        assert_eq!(out.status.code(), Some(code), "{file}.yaml exit code");
    }
}
