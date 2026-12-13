//! Deep nesting, as cfn-lint 1.61.0 meets it (09/12; the gap AWS cloudformation-validate had over cfn-rs, which
//! overflowed its stack 2000 levels deep):
//! * libyaml's `MAX_NESTING_LEVEL`: "exceeded maximum nesting depth" once 1000 collections are open with a block one
//!   innermost (at its `-`, or the `:` after a block mapping's first key), 1001 with a flow one (at its bracket);
//! * Python's recursion limit while cfn-lint constructs the document ("Template could not be parsed: maximum
//!   recursion depth exceeded"), modelled frame by frame in `load::python_recursion`;
//! * the schema walk stops where cfn-lint's validators run out of frames (their "Exception 'maximum recursion depth
//!   exceeded' raised while validating" lines are not ported, so they are the only lines allowed to be missing);
//! * the reader's control characters and tags no constructor takes (`!!python/...`).
//!
//! tests/nesting/<x>.out is cfn-lint's own output for <x>.yaml (random mixes of plain and tagged sequences and
//! mappings near the limits, chains around the thresholds, block and flow mixes). Generated cases check the big ones.
use std::process::Command;

fn run(dir: &str, file: &str) -> (Vec<String>, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir).args(["-f", "parseable", "--", file]).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect(), out.status.code().unwrap_or(-1))
}

#[test]
fn nesting_matches_cfn_lint() {
    let dir = format!("{}/tests/nesting", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".yaml")).collect();
    names.sort();
    assert!(names.len() >= 50);
    let mut e0000 = 0;
    for name in names {
        let (got, code) = run(&dir, &name);
        assert!((0..=32).contains(&code), "{name}: exit {code}");
        let want: Vec<String> = std::fs::read_to_string(format!("{dir}/{}.out", name.trim_end_matches(".yaml"))).unwrap().lines().map(str::to_string).collect();
        for l in &got {
            assert!(want.contains(l), "{name}: extra {l}");
        }
        for l in want.iter().filter(|l| !l.contains("recursion depth exceeded' raised while validating")) {
            assert!(got.contains(l), "{name}: missing {l}");
            e0000 += usize::from(l.contains(":E0000:"));
        }
    }
    assert!(e0000 >= 20, "{e0000}");
}

#[test]
fn big_nesting_never_crashes() {
    let dir = std::env::temp_dir().join(format!("cfnrs-nesting-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let block_maps = |n: usize| (0..n).map(|i| format!("{}k:{}", " ".repeat(i), if i + 1 == n { " x" } else { "" })).collect::<Vec<_>>().join("\n") + "\n";
    let block_seqs = |n: usize| std::iter::once("k:".to_string()).chain((0..n).map(|i| format!("{}-{}", " ".repeat(2 * i + 1), if i + 1 == n { " x" } else { "" }))).collect::<Vec<_>>().join("\n") + "\n";
    let flow = |n: usize| format!("Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Metadata: {}{}\n", "[".repeat(n), "]".repeat(n));
    let maps = |n: usize| format!("Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Metadata: {}x{}\n", "{a: ".repeat(n), "}".repeat(n));
    let cases: Vec<(&str, String, &str)> = vec![
        ("bm1000.yaml", block_maps(1000), "bm1000.yaml:1000:1001:1000:1002:E0000:exceeded maximum nesting depth"),
        ("bm999.yaml", block_maps(999), "bm999.yaml:1:1:1:1:E0000:Template could not be parsed: maximum recursion depth exceeded"),
        ("bs999.yaml", block_seqs(999), "bs999.yaml:1000:1998:1000:1999:E0000:exceeded maximum nesting depth"),
        ("bs998.yaml", block_seqs(998), "bs998.yaml:1:1:1:1:E0000:Template could not be parsed: maximum recursion depth exceeded"),
        ("f999.yaml", flow(999), "f999.yaml:4:1012:4:1013:E0000:exceeded maximum nesting depth"),
        ("f50000.yaml", flow(50_000), "f50000.yaml:4:1012:4:1013:E0000:exceeded maximum nesting depth"),
        ("f250.yaml", flow(250), "f250.yaml:1:1:1:1:E0000:Template could not be parsed: maximum recursion depth exceeded"),
        ("m500.yaml", maps(500), "m500.yaml:1:1:1:1:E0000:Template could not be parsed: maximum recursion depth exceeded"),
        ("m20000.yaml", maps(20_000), "m20000.yaml:4:4003:4:4004:E0000:exceeded maximum nesting depth"),
    ];
    for (name, text, want) in cases {
        std::fs::write(dir.join(name), text).unwrap();
        let (got, code) = run(dir.to_str().unwrap(), name);
        assert_eq!(got, vec![want.to_string()], "{name}");
        assert_eq!(code, 2, "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
