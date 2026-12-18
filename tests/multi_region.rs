//! More than one region (`-r a b`, `regions:` in `.cfnlintrc`, `AWS_REGION`): cfn-lint 1.63.0 checks GetAtt attribute
//! names (E1010, E6101) and GetAtt/Ref formats (E1040, E1041) once per group of regions that share a schema, inside a
//! resource's `Properties` only in the regions that have that resource's type too, prints the group's regions in the
//! E1010/E6101 message and drops repeated lines. cfnrs follows us-east-1's schema, so it reports the group that holds
//! it, and nothing when no region given has it.
//! tests/multi_region/<file>-<regions>.out (t.yaml has no prefix) is what cfn-lint printed with `-r <regions>` (`_`
//! between them), `-f parseable`, PYTHONHASHSEED=0 and `env -i`; env-cn-north-1.out is t.yaml with AWS_REGION and no
//! `-r`; rc.out is rc/t.yaml with rc/.cfnlintrc giving us-east-1 and us-west-2 (aws-cloudformation-templates
//! ELBWithLockedDownAutoScaledInstances lost its E1040 that way in 0.2.1).
use std::process::Command;

fn run(dir: &str, file: &str, regions: &[&str], env: &[(&str, &str)]) -> Vec<String> {
    let home = std::env::temp_dir().join("cfnrs-multi-region-home");
    std::fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cfnrs"));
    cmd.current_dir(dir).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", &home).envs(env.iter().copied());
    cmd.args(["-f", "parseable"]);
    if !regions.is_empty() {
        cmd.arg("-r").args(regions);
    }
    let out = cmd.args(["--", file]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect()
}

fn want(dir: &str, name: &str) -> Vec<String> {
    std::fs::read_to_string(format!("{dir}/{name}.out")).unwrap().lines().map(str::to_string).collect()
}

#[test]
fn multi_region_matches_cfn_lint() {
    let dir = format!("{}/tests/multi_region", env!("CARGO_MANIFEST_DIR"));
    let cases = [
        "default",
        "us-east-1_us-west-2",
        "us-west-2_eu-west-1",
        "eu-west-1_us-east-1_ap-southeast-1",
        "cn-north-1_us-gov-west-1",
        "me-south-1_us-west-2",
        "us-east-1_us-east-1",
        "t2-us-east-1_cn-north-1",
        "t2-us-west-2_cn-north-1_eu-west-1",
        "t2-cn-north-1",
    ];
    for name in cases {
        let (file, regions) = match name.strip_prefix("t2-") {
            Some(r) => ("t2.yaml", r),
            None => ("t.yaml", name),
        };
        let regions: Vec<&str> = if regions == "default" { Vec::new() } else { regions.split('_').collect() };
        let w = want(&dir, name);
        if file == "t.yaml" {
            assert!(w.iter().any(|l| l.contains(":E1040:")) && w.iter().any(|l| l.contains(":E1041:")), "{name}: recording lacks E1040/E1041");
        }
        assert_eq!(run(&dir, file, &regions, &[]), w, "{name}");
    }
    assert_eq!(run(&dir, "t.yaml", &[], &[("AWS_REGION", "cn-north-1")]), want(&dir, "env-cn-north-1"), "AWS_REGION");
    assert_eq!(run(&format!("{dir}/rc"), "t.yaml", &[], &[]), want(&dir, "rc"), "rc/.cfnlintrc");
}
