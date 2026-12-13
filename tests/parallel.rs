//! Linting many templates on all cores must print exactly what one thread prints: same stdout, same log lines (time
//! stamps aside), same exit code — also when a template stops the run (exit 32) part way through the list.
use std::process::Command;

fn run(jobs: &str, args: &[&str]) -> (String, String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus"))
        .env("CFNRS_JOBS", jobs)
        .env("CFNRS_TODAY", "2026-12-07")
        .args(args)
        .output()
        .expect("cfnrs runs");
    let err = String::from_utf8_lossy(&out.stderr).lines().map(|l| l.splitn(3, ' ').nth(2).unwrap_or(l).to_string()).collect::<Vec<_>>().join("\n");
    (String::from_utf8_lossy(&out.stdout).into_owned(), err, out.status.code())
}

fn templates() -> Vec<String> {
    let mut v = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/templates"))];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("corpus dir").flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "yaml" || x == "json") {
                v.push(p.strip_prefix(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/")).expect("in corpus").to_string_lossy().into_owned());
            }
        }
    }
    v.sort();
    v
}

#[test]
fn all_cores_print_what_one_thread_prints() {
    let files = templates();
    assert!(files.len() > 200, "{}", files.len());
    for extra in [&["-f", "parseable", "--info"][..], &["-f", "json", "--include-checks", "I", "--include-experimental"][..], &["-f", "sarif"][..]] {
        let args: Vec<&str> = extra.iter().copied().chain(["-t"]).chain(files.iter().map(String::as_str)).collect();
        let one = run("1", &args);
        let many = run("4", &args);
        assert_eq!(one.2, many.2, "exit code {extra:?}");
        assert_eq!(one.0, many.0, "stdout {extra:?}");
        assert_eq!(one.1, many.1, "stderr {extra:?}");
    }
}

#[test]
fn a_stopping_template_stops_the_same_way_on_all_cores() {
    // a Metadata region cfn-lint does not know makes it log an error and exit 32 without reporting later templates
    let dir = std::env::temp_dir().join(format!("cfnrs-par-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut names = Vec::new();
    for i in 0..40 {
        let body = if i == 17 {
            "Metadata:\n  cfn-lint:\n    config:\n      regions: [vpc-zzz]\nResources:\n  T:\n    Type: AWS::SNS::Topic\n".to_string()
        } else {
            format!("Resources:\n  T{i}:\n    Type: AWS::SNS::Topic\n    Properties:\n      Bogus{i}: 1\n")
        };
        let p = dir.join(format!("t{i:02}.yaml"));
        std::fs::write(&p, body).expect("write");
        names.push(p.to_string_lossy().into_owned());
    }
    let args: Vec<&str> = ["-f", "parseable", "--info", "-t"].into_iter().chain(names.iter().map(String::as_str)).collect();
    let one = run("1", &args);
    let many = run("4", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(one, many);
    assert_eq!(one.2, Some(32));
    // as cfn-lint: nothing on stdout, the log shows the scan stopped at the 18th template
    assert!(one.0.is_empty() && one.1.contains("t17.yaml") && !one.1.contains("t18.yaml"), "{}", one.1);
}
