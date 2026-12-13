//! A plain scalar PyYAML resolves to a timestamp but `datetime` refuses (month 18, Feb 29 of a common year, hour 24, a
//! zone of a day or more) makes cfn-lint fail the whole template with E0000 and report nothing else. Expected lines come
//! from cfn-lint 1.61.0 run on each value as `TopicName` (tests/yaml_timestamps/cases.tsv: value, then its E0000 line
//! from `1:1:...`, empty when cfn-lint loads it).
use std::process::Command;

#[test]
fn impossible_yaml_timestamps_fail_the_template_like_pyyaml() {
    let cases = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/yaml_timestamps/cases.tsv")).expect("cases");
    let dir = std::env::temp_dir().join(format!("cfnrs-ts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut n = 0;
    for (i, line) in cases.lines().enumerate() {
        let (value, want) = line.split_once('\t').expect("tab");
        let f = dir.join(format!("t{i}.yaml"));
        std::fs::write(&f, format!("Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: {value}\n")).expect("write");
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable"]).arg(&f).output().expect("cfnrs runs");
        let text = String::from_utf8_lossy(&out.stdout);
        // drop the file name as printed (a Windows path holds a drive colon, so not at the first `:`)
        let shown = format!("{}:", f.display());
        let got = text.lines().filter(|l| l.contains(":E0000:")).map(|l| l.strip_prefix(shown.as_str()).unwrap_or(l)).collect::<Vec<_>>().join("\n");
        assert_eq!(got, want, "{value}");
        n += 1;
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(n >= 40, "{n}");
}
