//! `--cfn-lint-os linux|windows|macos` (default: the system cfnrs runs on): cfn-lint prints its E0002 lines in the order it
//! loaded the rules (an unsorted `os.walk`: NTFS name order on Windows, the filesystem's order on Linux) and Python
//! writes `\r\n` to text streams on Windows. tests/osmode/<x>.windows.out is cfn-lint 1.61.0 run on the Windows PC
//! (PC lot 207), <x>.linux.out the same cfn-lint run on Linux (PYTHONHASHSEED=0). Answers moved to cfn-lint 1.63.0, which
//! no longer raises in W2001/W2501 (lines dropped from both); w4/w5 (two raises each) have a 1.63.0 Linux answer and a
//! Windows one from the NTFS order generator (scripts/thu_tu_luat.py), not yet run on the Windows PC.
use std::process::Command;

fn run(os: &str, file: &str) -> Vec<u8> {
    let dir = format!("{}/tests/osmode", env!("CARGO_MANIFEST_DIR"));
    Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&dir).args(["--cfn-lint-os", os, "-f", "parseable", file]).output().unwrap().stdout
}

#[test]
fn e0002_order_and_line_ends_follow_the_system() {
    let dir = format!("{}/tests/osmode", env!("CARGO_MANIFEST_DIR"));
    let mut differ = 0;
    for i in 0..6 {
        let file = format!("w{i}.json");
        let linux = std::fs::read_to_string(format!("{dir}/w{i}.linux.out")).unwrap();
        let windows = std::fs::read_to_string(format!("{dir}/w{i}.windows.out")).unwrap();
        differ += usize::from(linux != windows);
        assert_eq!(String::from_utf8(run("linux", &file)).unwrap(), linux, "{file} linux");
        let w = String::from_utf8(run("windows", &file)).unwrap();
        assert_eq!(w, windows.replace('\n', "\r\n"), "{file} windows");
    }
    assert!(differ >= 2, "{differ}");
}

#[test]
fn bad_os_is_an_argument_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["--cfn-lint-os", "mac", "x.yaml"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid choice: 'mac'"));
}

/// macOS (APFS name-hash order, not yet checked on a real Mac): `\n` line ends, the same lines as Linux, E0002 lines
/// only reordered; E1001 loads after E3724 there, so E3724's own lines come first as on Linux.
#[test]
fn macos_is_linux_with_the_apfs_rule_order() {
    let dir = format!("{}/tests/osmode", env!("CARGO_MANIFEST_DIR"));
    for i in 0..4 {
        let file = format!("w{i}.json");
        let linux = std::fs::read_to_string(format!("{dir}/w{i}.linux.out")).unwrap();
        let mac = String::from_utf8(run("macos", &file)).unwrap();
        assert!(!mac.contains('\r'));
        let (mut a, mut b): (Vec<&str>, Vec<&str>) = (linux.lines().collect(), mac.lines().collect());
        let same: Vec<bool> = a.iter().zip(&b).map(|(x, y)| x == y || x.contains("E0002") && y.contains("E0002")).collect();
        assert!(same.iter().all(|x| *x), "{file}");
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b, "{file}");
    }
    let pc = format!("{}/tests/pc_209_210", env!("CARGO_MANIFEST_DIR"));
    let out = |os: &str| Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(&pc).env("CFNRS_TODAY", "2026-12-07").args(["--cfn-lint-os", os, "-f", "parseable", "e3724ord.json"]).output().unwrap().stdout;
    assert_eq!(out("macos"), out("linux"));
}
