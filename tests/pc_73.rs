//! Lines of PC batch 203 (cfn-lint 1.61.0) that this build printed wrong, cut down to small templates: every
//! tests/pc_73/<name>.json|yaml is compared with <name>.out, what cfn-lint 1.61.0 printed for it (snip73,
//! PYTHONHASHSEED=0), kept to the rules this build implements.
//! e3023-*: `build_instance_from_scenario` drops `None` items from nested lists even with no condition, the error path counts
//! the items left, and `get_location_yaml` reads that index in the list as written (a null there: the key's position).
//! e3035-*: DeletionPolicy/UpdateReplacePolicy clean their errors down the context (the lines under E1019 are E3035/E3036).
use std::process::Command;

#[test]
fn pc_73_templates_match_cfn_lint() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let implemented = String::from_utf8(Command::new(bin).arg("--implemented").output().unwrap().stdout).unwrap();
    let done: Vec<&str> = implemented.split_whitespace().collect();
    let mut names: Vec<_> = std::fs::read_dir(format!("{dir}/tests/pc_73")).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".json") || n.ends_with(".yaml")).collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let f = format!("{dir}/tests/pc_73/{name}");
        let stem = &name[..name.len() - 5];
        let out = Command::new(bin).env("CFNRS_TODAY", "2026-12-07").args(["-f", "parseable", &f]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{f}:"), "");
        let mut got: Vec<&str> = text.lines().collect();
        got.sort();
        let want = std::fs::read_to_string(format!("{dir}/tests/pc_73/{stem}.out")).unwrap();
        let mut want: Vec<&str> = want.lines().filter(|l| l.split(':').nth(4).is_some_and(|r| done.contains(&r))).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
    }
}
