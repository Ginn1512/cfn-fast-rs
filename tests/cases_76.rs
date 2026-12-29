//! Rules with no case among cfn-lint's fixtures (branch 76): every tests/cases_76/<name>.yaml is checked with the flags in
//! <name>.args (run from this directory, the template first: cfnrs reads `--` as standard input) and compared with <name>.out, what cfn-lint 1.61.0 printed for it
//! (snip76b, PYTHONHASHSEED=0; W1030-nested-if, W1030-if-region and E3026-*: cfn-lint 1.64.0, issues 36, 37, 38 and real templates like
//! them), kept to the rules this build implements. E1002/I1002 need a template of
//! about 1 MB: it is written at test time, not stored.
use std::process::Command;

fn lines(bin: &str, cwd: &str, args: &[String], done: &[&str]) -> Vec<String> {
    let out = Command::new(bin).current_dir(cwd).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable"]).args(args).output().unwrap();
    let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_once(':').map(|(_, r)| r.to_string())).collect();
    got.retain(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r)));
    got.sort();
    got
}

fn want(path: &str, done: &[&str]) -> Vec<String> {
    let mut w: Vec<String> = std::fs::read_to_string(path).unwrap().lines().filter(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r))).map(str::to_string).collect();
    w.sort();
    w
}

#[test]
fn cases_76_match_cfn_lint() {
    let dir = format!("{}/tests/cases_76", env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".yaml")).collect();
    names.sort();
    assert!(names.len() >= 4);
    for name in names {
        let stem = &name[..name.len() - 5];
        let mut args: Vec<String> = std::fs::read_to_string(format!("{dir}/{stem}.args")).unwrap_or_default().split_whitespace().map(str::to_string).collect();
        args.insert(0, name.clone());
        let w = want(&format!("{dir}/{stem}.out"), &done);
        assert!(!w.is_empty(), "{name}");
        assert_eq!(lines(bin, &dir, &args, &done), w, "{name}");
    }
}

#[test]
fn template_size_limits_match_cfn_lint() {
    let tmp = env!("CARGO_TARGET_TMPDIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let done = ["E1002", "I1002"];
    let head = "Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Metadata:\n      Pad: ";
    for (rule, size) in [("E1002", 1_000_001), ("I1002", 900_001), ("none", 900_000)] {
        let name = format!("size76-{rule}.yaml");
        std::fs::write(format!("{tmp}/{name}"), format!("{head}{}\n", "x".repeat(size - head.len() - 1))).unwrap();
        let got = lines(bin, tmp, &[name, "-c".into(), "I".into()], &done);
        let w = if rule == "none" { Vec::new() } else { want(&format!("{}/tests/cases_76/{rule}.out", env!("CARGO_MANIFEST_DIR")), &done) };
        assert_eq!(got, w, "{rule}");
    }
}
