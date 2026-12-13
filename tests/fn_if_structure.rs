//! E1028 (`Fn::If` structure) and E1033 (`Fn::GetStackOutput`): expectations from cfn-lint 1.61.0.
use std::process::Command;

fn run(name: &str, body: &str) -> String {
    let dir = std::env::temp_dir().join(format!("cfnrs-e1028-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join(format!("{name}.yaml"));
    std::fs::write(&f, body).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable"]).arg(&f).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).replace(&format!("{}:", f.display()), "");
    std::fs::remove_dir_all(&dir).ok();
    text
}

const IF: &str = r#"Conditions:
  A: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Q:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: {"Fn::If": [B, x, y]}
      DelaySeconds: {"Fn::If": [A, 1]}
"#;

const GSO: &str = r#"Resources:
  Q:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: {"Fn::GetStackOutput": {StackName: s}}
"#;

#[test]
fn fn_if_with_an_unknown_condition_or_a_bad_shape() {
    assert_eq!(run("if", IF), "7:30:7:31:E1028:'B' is not one of ['A']\n8:22:8:30:E1028:expected minimum item count: 3, found: 2\n");
}

#[test]
fn get_stack_output_needs_its_keys() {
    assert_eq!(run("gso", GSO), "5:19:5:39:E1033:'OutputName' is a required property\n");
}
