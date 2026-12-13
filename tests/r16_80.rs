//! Branch 80: rules only a user schema reaches. Each tests/r16/<RULE>/<RULE>.yaml is checked with the flags in <RULE>.args
//! (run from that directory, the template first) against <RULE>.out, what cfn-lint 1.61.0 printed for it
//! (snip80, PYTHONHASHSEED=0), kept to the rules this build implements.
use std::process::Command;

const MINE: [&str; 2] = ["E3008", "E3040"];

#[test]
fn r16_80_match_cfn_lint() {
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let keep = |l: &str| l.split(':').nth(5).is_some_and(|r| done.contains(&r));
    for rule in MINE {
        let dir = format!("{}/tests/r16/{rule}", env!("CARGO_MANIFEST_DIR"));
        let mut args: Vec<String> = std::fs::read_to_string(format!("{dir}/{rule}.args")).unwrap_or_default().split_whitespace().map(str::to_string).collect();
        args.insert(0, format!("{rule}.yaml"));
        let out = Command::new(bin).current_dir(&dir).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable"]).args(&args).output().unwrap();
        let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().filter(|l| keep(l)).map(str::to_string).collect();
        let mut want: Vec<String> = std::fs::read_to_string(format!("{dir}/{rule}.out")).unwrap().lines().filter(|l| keep(l)).map(str::to_string).collect();
        got.sort();
        want.sort();
        assert!(want.iter().any(|l| l.contains(&format!(":{rule}:"))), "{rule}");
        assert_eq!(got, want, "{rule}");
    }
}
