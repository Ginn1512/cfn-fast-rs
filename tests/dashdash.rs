//! `--` on the command line as cfn-lint 1.61.0 (Python 3.13 argparse) reads it: an option taking values never consumes
//! `--` (`-t -- x.yaml` is "expected at least one argument"), and the values stop at it. Expected stdout, stderr and
//! exit code are cfn-lint's own (tests/dashdash/<n>.out/.err/.code for line n of cases.txt).
use std::process::{Command, Stdio};

#[test]
fn double_dash_reads_like_cfn_lint() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dashdash");
    let cases = std::fs::read_to_string(format!("{dir}/cases.txt")).expect("cases");
    for (i, line) in cases.lines().enumerate() {
        let n = i + 1;
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(line.split(' ')).stdin(Stdio::null()).output().expect("cfnrs runs");
        let want = |ext: &str| std::fs::read_to_string(format!("{dir}/{n}.{ext}")).expect("expected file");
        assert_eq!(String::from_utf8_lossy(&out.stdout), want("out"), "stdout of {line}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), want("err"), "stderr of {line}");
        assert_eq!(out.status.code().map(|c| c.to_string()), Some(want("code").trim().to_string()), "exit code of {line}");
    }
}
