//! A value built from many parameters, each read twice, has one combination per choice of every parameter: cfnrs may not
//! try them all (a public template with a dozen of them ran for minutes).
use std::process::Command;
use std::time::Instant;

/// The seconds cfnrs takes on `template`, which must not crash it.
fn seconds(name: &str, template: String) -> u64 {
    let file = std::env::temp_dir().join(format!("cfnrs-bounded-{name}-{}.json", std::process::id()));
    std::fs::write(&file, template).unwrap();
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).arg(&file).output().unwrap();
    std::fs::remove_file(&file).unwrap();
    assert!(out.status.code().is_some_and(|c| c < 100), "{:?}", out.status);
    start.elapsed().as_secs()
}

/// `Fn::Select` inside the index of a `Fn::Select`, six deep, each index with 24 values: 24^6 without a bound.
#[test]
fn functions_inside_functions_do_not_multiply() {
    let index: Vec<String> = (0..24).map(|i| format!("\"{}\"", "0".repeat(i + 1))).collect();
    let mut value = "{\"Ref\": \"I\"}".to_string();
    for _ in 0..6 {
        value = format!("{{\"Fn::Select\": [{value}, [{{\"Ref\": \"I\"}}, \"x\"]]}}");
    }
    let template = format!("{{\"Parameters\": {{\"I\": {{\"Type\": \"String\", \"AllowedValues\": [{}], \"Default\": \"0\"}}}}, \"Resources\": {{\"T\": {{\"Type\": \"AWS::SNS::Topic\", \"Properties\": {{\"TopicName\": {value}}}}}}}}}", index.join(", "));
    assert!(seconds("select", template) < 10);
}

#[test]
fn many_parameters_read_twice_do_not_multiply() {
    let names: Vec<String> = (0..24).map(|i| format!("P{i}")).collect();
    let parameters: Vec<String> = names.iter().map(|n| format!("\"{n}\": {{\"Type\": \"String\", \"AllowedValues\": [\"a\", \"b\", \"c\", \"d\"], \"Default\": \"a\"}}")).collect();
    let refs: Vec<String> = names.iter().chain(&names).map(|n| format!("{{\"Ref\": \"{n}\"}}")).collect();
    let template = format!(
        "{{\"Parameters\": {{{}}}, \"Resources\": {{\"T\": {{\"Type\": \"AWS::SNS::Topic\", \"Properties\": {{\"TopicName\": {{\"Fn::Join\": [\"-\", [{}]]}}}}}}}}}}",
        parameters.join(", "),
        refs.join(", ")
    );
    let file = std::env::temp_dir().join(format!("cfnrs-bounded-{}.json", std::process::id()));
    std::fs::write(&file, template).unwrap();
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).arg(&file).output().unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}
