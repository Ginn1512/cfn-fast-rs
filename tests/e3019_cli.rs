//! E3019 against cfn-lint 1.61.0 run with `PYTHONHASHSEED=0` and `=1` (`tests/e3019/<name>.seed<N>.out`, E3019 lines
//! only; probes in snip69): same lines, same order inside the printed set.
use std::process::Command;

fn e3019(name: &str, seed: u32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e3019"))
        .args(["--python-hash-seed", &seed.to_string(), "-f", "parseable", "-t", name])
        .env("CFNRS_TODAY", "2026-12-07")
        .output()
        .expect("cfnrs runs");
    String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.contains(":E3019:")).map(|l| format!("{l}\n")).collect()
}

#[test]
fn e3019_matches_cfn_lint_under_two_seeds() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e3019");
    let mut checked = 0;
    for name in ["primary_identifiers.yaml", "s1.yaml", "s2.yaml", "s3.yaml", "s4.yaml", "s5.yaml", "s6.yaml", "empty_if.yaml"] {
        for seed in [0, 1] {
            let want = std::fs::read_to_string(format!("{dir}/{name}.seed{seed}.out")).expect("expected output");
            assert_eq!(e3019(name, seed), want, "{name} seed {seed}");
            checked += want.lines().count();
        }
    }
    assert!(checked > 150, "{checked}");
}

#[test]
fn e3019_default_seed_is_zero() {
    assert_eq!(e3019("s1.yaml", 0), {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e3019")).args(["-f", "parseable", "-t", "s1.yaml"]).output().expect("cfnrs runs");
        String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.contains(":E3019:")).map(|l| format!("{l}\n")).collect::<String>()
    });
}
