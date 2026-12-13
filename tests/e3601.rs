//! E3601 (Step Functions definitions: mapping, JSON string, `Fn::Sub`/`Fn::Join`, nested `StartAt`, JSONata, SAM,
//! `DefinitionSubstitutions`, raises) and W6001 (imports under an output's `Value`, nested in functions and `Ref`).
//! Every `.out` is cfn-lint 1.61.0's own output (an isolated user, `env -i`, PYTHONHASHSEED=0), E1101 (the exception line
//! of the `cfnLint` keyword) included since 09/12.
use std::process::Command;

fn check(dir: &str) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok().map(|e| e.file_name().into_string().unwrap())).filter(|n| !n.ends_with(".out")).collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable", &name]).current_dir(&dir).env("CFNRS_TODAY", "2026-12-07").output().unwrap();
        let stem = name.rsplit_once('.').unwrap().0;
        let want: String = std::fs::read_to_string(dir.join(format!("{stem}.out"))).unwrap().lines().map(|l| format!("{l}\n")).collect();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{name}");
    }
}

#[test]
fn e3601_matches_cfn_lint() {
    check("tests/e3601");
}

#[test]
fn w6001_matches_cfn_lint() {
    check("tests/w6001");
}
