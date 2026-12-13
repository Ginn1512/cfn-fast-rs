//! Template file patterns (`-t` goes through `glob.glob(recursive=True)`, then `sorted(str(Path(x)))`) on the same
//! tree as tools/cfnlint_pc.py `GLOB_CAY`: tests/glob_win/l<i>.out is cfn-lint 1.61.0 on Linux (lab), w<i>.out cfn-lint
//! 1.61.0 on the PC's Windows (byte for byte, CRLF), for the pattern at index i of patterns.json. On Windows paths join
//! with `\`, `fnmatch` folds case, a directory reads as "Permission denied", and `g/**` has `g` itself on both.
//! `G/*.YAML` needs a file system that folds case: checked on Windows only.
use std::process::Command;

#[test]
fn glob_matches_cfn_lint_on_linux_and_windows() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let bin = env!("CARGO_BIN_EXE_cfnrs");
    let root = std::env::temp_dir().join(format!("cfnrs-glob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for t in ["A.yaml", "b.yaml", "Sub/c.yaml", "sub2/D.YAML", "sub2/deep/e.yml", ".an/f.yaml", "Sub/.g.yaml"] {
        let p = root.join("g").join(t);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties: {Foo: 1}\n").unwrap();
    }
    let patterns: Vec<String> = {
        let text = std::fs::read_to_string(format!("{manifest}/tests/glob_win/patterns.json")).unwrap();
        text.trim().trim_start_matches('[').trim_end_matches(']').split("\", \"").map(|s| s.trim_matches('"').replace("\\\\", "\\")).collect()
    };
    assert_eq!(patterns.len(), 8);
    let mut checked = 0;
    for (i, pat) in patterns.iter().enumerate() {
        for (os, file) in [("linux", format!("l{i}.out")), ("windows", format!("w{i}.out"))] {
            if os == "windows" && pat == "G/*.YAML" && !cfg!(windows) {
                continue;
            }
            let out = Command::new(bin).current_dir(&root).env("CFNRS_TODAY", "2026-12-07").args(["--cfn-lint-os", os, "-f", "parseable", "-t", pat]).output().unwrap();
            let want = std::fs::read(format!("{manifest}/tests/glob_win/{file}")).unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want), "{os} {pat}");
            checked += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(checked, if cfg!(windows) { 16 } else { 15 });
}
