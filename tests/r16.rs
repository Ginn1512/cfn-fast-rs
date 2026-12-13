//! Rules once thought unreachable in cfn-lint 1.61.0 (branch 81): every tests/r16/<RULE>/<RULE>.yaml is checked with
//! the flags in <RULE>.args (run from its directory) against <RULE>.out, what cfn-lint 1.61.0 printed for it
//! (snip81, PYTHONHASHSEED=0). The lines of <RULE> must match exactly; every other line cfnrs prints
//! must be in the answer too (no extra; lines of rules not ported there may be missing).
use std::process::Command;

#[test]
fn r16_rules_match_cfn_lint() {
    let root = format!("{}/tests/r16", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let mut rules: Vec<String> = std::fs::read_dir(&root).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).collect();
    rules.sort();
    assert!(!rules.is_empty());
    for rule in rules {
        let dir = format!("{root}/{rule}");
        let mut args: Vec<String> = std::fs::read_to_string(format!("{dir}/{rule}.args")).unwrap_or_default().split_whitespace().map(str::to_string).collect();
        args.splice(0..0, ["-f".to_string(), "parseable".to_string(), "-t".to_string(), format!("{rule}.yaml")]);
        let out = Command::new(bin).current_dir(&dir).args(&args).output().unwrap();
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{rule}.out")).unwrap().lines().map(str::to_string).collect();
        let of = |v: &[String]| -> Vec<String> { v.iter().filter(|l| l.split(':').nth(5) == Some(rule.as_str())).cloned().collect() };
        assert!(!of(&want).is_empty(), "{rule}");
        assert_eq!(of(&got), of(&want), "{rule}");
        for l in &got {
            assert!(want.contains(l), "{rule}: extra {l}");
        }
    }
}
