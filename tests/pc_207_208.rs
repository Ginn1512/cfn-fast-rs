//! Extras the PC lots 207 and 208 found (cfn-lint 1.61.0 output in tests/pc_207_208/<x>.out, PYTHONHASHSEED=0):
//! a dynamic reference under `Fn::If` keeps its own rule (E1051, not E1028/E6101); cfnGather skips a null value;
//! E3026 builds its scenarios with the template solver (two literals are a constant); W8003 on a clean dynamic
//! reference or `${...}`; the `Fn::Sub` key of a variable error has no position (an `UpdatePolicy` that is an
//! `Fn::If`). Every line cfnrs prints must be in the answer, and every answer line but the known gaps printed.
use std::process::Command;

#[test]
fn pc_207_208_extras_gone() {
    let dir = format!("{}/tests/pc_207_208", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    // not ported: a string `Fn::If` iterated by character in resource properties; E1029 on `${Res.Attr}` in Conditions
    let gaps = [":E1161:", ":E3031:", "${Q.Arn}"];
    let mut checked = 0;
    for x in ["d.yaml", "g.yaml", "e.yaml", "w.yaml", "w2.yaml", "j1.json", "j4.json"] {
        let out = Command::new(bin).current_dir(&dir).args(["-f", "parseable", x]).output().unwrap();
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let stem = x.split('.').next().unwrap();
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{stem}.out")).unwrap().lines().map(str::to_string).collect();
        for l in &got {
            assert!(want.contains(l), "{x}: extra {l}");
        }
        for l in &want {
            if !gaps.iter().any(|g| l.contains(g)) {
                assert!(got.contains(l), "{x}: missing {l}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 25, "{checked}");
}
