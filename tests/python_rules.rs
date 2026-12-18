//! `-a DIR` with Python rules: cfn-lint imports every `[A-Za-z1-9]*.py` in DIR and its subdirectories. cfnrs cannot
//! run them, so it says so on stderr (and only then), and its findings stay those of the built-in rules.
use std::process::Command;

fn run(dir: &std::path::Path) -> (String, String, i32) {
    let o = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
        .args(["-a", dir.to_str().unwrap(), "--", "corpus/templates/good/generic.yaml"])
        .output()
        .unwrap();
    (String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into(), o.status.code().unwrap())
}

#[test]
fn python_rules_in_a_subfolder_are_named_and_helpers_are_not() {
    let root = std::env::temp_dir().join(format!("cfnrs-pyrules-{}", std::process::id()));
    let deep = root.join("deep");
    let helpers = root.join("helpers");
    std::fs::create_dir_all(deep.join("s3")).unwrap();
    std::fs::create_dir_all(&helpers).unwrap();
    std::fs::write(deep.join("s3").join("BucketEncryption.py"), "").unwrap();
    std::fs::write(helpers.join("__init__.py"), "").unwrap();
    std::fs::write(helpers.join("_common.py"), "").unwrap();

    let (out, err, code) = run(&deep);
    assert!(err.contains("are not run by cfnrs"), "stderr: {err}");
    assert_eq!((out.as_str(), code), ("", 0));

    // files cfn-lint never loads as rules: nothing to warn about
    let (out, err, code) = run(&helpers);
    assert_eq!((out.as_str(), err.as_str(), code), ("", "", 0));
    std::fs::remove_dir_all(&root).unwrap();
}
