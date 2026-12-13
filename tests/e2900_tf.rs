//! cfn-lint 1.61.0 drops the --parameters sets once a non-empty `Transform` is declared (transform.py rebuilds the
//! context), so E2900 is silent then; `Transform: []` keeps them. Expected output is cfn-lint's own (tests/e2900_tf/*.out).
use std::process::Command;

#[test]
fn parameter_sets_are_dropped_after_a_transform() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2900_tf");
    for i in 11..=15 {
        let name = format!("v{i}.yaml");
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(["-f", "parseable", "-t", &name, "--parameters", "P=Zed"]).output().expect("cfnrs runs");
        let want = std::fs::read_to_string(format!("{dir}/v{i}.out")).expect("expected");
        let mut got: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap_or("").lines().collect();
        let mut w: Vec<&str> = want.lines().collect();
        got.sort_unstable();
        w.sort_unstable();
        assert_eq!(got, w, "{name}");
    }
}
