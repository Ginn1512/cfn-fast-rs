//! `--build-graph` against cfn-lint 1.61.0: each tests/dot/*.dot is the file cfn-lint wrote next to the template named
//! in the matching .src (a path in corpus/). Every byte must match.
use std::process::Command;

#[test]
fn dot_files_match_cfn_lint_byte_for_byte() {
    let root = env!("CARGO_MANIFEST_DIR");
    let dir = std::env::temp_dir().join(format!("cfnrs-dot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut n = 0;
    for e in std::fs::read_dir(format!("{root}/tests/dot")).unwrap().flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "src") {
            continue;
        }
        let src = std::fs::read_to_string(&p).unwrap();
        let name = format!("t{n}.yaml");
        std::fs::copy(format!("{root}/corpus/{src}"), dir.join(&name)).unwrap();
        Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["--build-graph", "-t", &name]).current_dir(&dir).output().unwrap();
        let got = std::fs::read(dir.join(format!("{name}.dot"))).unwrap();
        assert_eq!(got, std::fs::read(p.with_extension("dot")).unwrap(), "{src}");
        n += 1;
    }
    assert!(n >= 8);
    let _ = std::fs::remove_dir_all(&dir);
}
