//! Shapes first met on public templates nobody wrote for cfnrs (aws-samples/serverless-patterns, 526 files, 23/12),
//! each checked file by file against cfn-lint 1.64.0: `<case>.out` is cfn-lint's parseable output and `<case>.code`
//! its exit code, both recorded with `PYTHONHASHSEED=0` in this directory.
//!
//! - `eof_*`: a block scalar, or a `\` in a double-quoted one, on the last line with no line break after it. The YAML
//!   parser used to panic there, which aborted the whole run, every other file's findings included.
//! - `flow_tag_comma`: a tag followed by `,` in a flow collection (`[!Ref, b]`), another panic.
//! - `eof_odd_*`: odd endings first written to try the fixes: a byte order mark, CRLF, a block scalar in a list (its
//!   end position), tags before `,` in flow mappings and nested flow collections.
//! - `alias_*`, `anchor_*`: what PyYAML refuses past its parser (an alias to nothing, an anchor used twice, a node inside
//!   itself), found by feeding cut and shuffled templates to both tools (29/12); `repr_*`: characters Python escapes.
//! - `json_*`: an escape YAML does not have makes cfn-lint read the file again as JSON and report what stops that reader;
//!   `word_*`: a plain `=` or `<<` as a value; `numbers_as_pyyaml`, `function_under_resources`: found by a reviewer.
//! - `sam_package_paths`: W3002 says nothing under the serverless transform, also with no `AWS::Serverless::` resource.
//! - `webfunction`: `GetAtt` on `AWS::Serverless::WebFunction` answers with `AWS::Lambda::WebFunction`'s attributes.
//! - `raise_*`: with a `Transform`, cfn-lint builds the resource graph outside any `try`; a shape that makes it raise
//!   ends the run with a traceback, nothing printed and exit 1. `no_raise_*` are the near misses that do not.
//! - `graph_dropped_by_output_sub`: an output's `Fn::Sub` whose variables are a number makes the graph build raise
//!   (without a `Transform` the error is caught and the graph is dropped, so W3005 says nothing).
//! - `if_in_policy_*`: an `Fn::If` that is a whole `UpdatePolicy`: the scenario tried is no fact for W1028, and W1019 and
//!   W1020 sit on the policy's key. `short_sub_*`: the text of a `!Sub` that `AWS::LanguageExtensions` expands has no
//!   position. `sub_unused_beside_moved_select`: an error moved to a parameter stops W1019. `foreach_too_many`: nested
//!   loops of 100,000 resources (E0001), which used to take minutes.
//!   `w1035_select_beside_ifs`: only the item an `Fn::Select` picks is read. `w8001_section_is_a_tag`: its key has no place.
//!   `w1030_condition_that_cannot_hold`: no value where the resource never exists.
//!   All found by a reviewer's generator (29/12).
//! - `engine_in_capitals`, `contains_under_if`, `sg_ref_other_branch`, `allowed_values_not_text`: values read under the
//!   wrong conditions, or before another rule changed them, found by feeding variants to both tools (29/12).
use std::process::Command;

fn dir() -> String {
    format!("{}/tests/outside", env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> (String, String, i32) {
    let o = Command::new(env!("CARGO_BIN_EXE_cfnrs")).current_dir(dir()).env("PYTHONHASHSEED", "0").args(args).output().unwrap();
    (String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into(), o.status.code().unwrap_or(-1))
}

#[test]
fn each_case_answers_as_cfn_lint() {
    let mut n = 0;
    for e in std::fs::read_dir(dir()).unwrap() {
        let p = e.unwrap().path();
        let Some(name) = p.file_name().and_then(|f| f.to_str()) else { continue };
        let Some(stem) = name.strip_suffix(".yaml").or_else(|| name.strip_suffix(".json")) else { continue };
        let Ok(want) = std::fs::read_to_string(format!("{}/{stem}.out", dir())) else { continue };
        let code: i32 = std::fs::read_to_string(format!("{}/{stem}.code", dir())).unwrap().trim().parse().unwrap();
        let (out, err, got) = run(&["-f", "parseable", name]);
        assert_eq!(out.lines().collect::<Vec<_>>(), want.lines().collect::<Vec<_>>(), "{stem}");
        assert_eq!(got, code, "{stem}: {err}");
        n += 1;
    }
    assert!(n >= 16, "{n} cases");
}

/// `<case>.info`: what cfn-lint prints with `-c I`, where the point of the case is an informational rule.
#[test]
fn each_informational_case_answers_as_cfn_lint() {
    for (stem, ext) in [("i2530_globals_without_properties", "yaml"), ("sam_resources_near_the_limit", "json")] {
        let want = std::fs::read_to_string(format!("{}/{stem}.info", dir())).unwrap();
        let (out, err, _) = run(&["-f", "parseable", "-c", "I", "--", &format!("{stem}.{ext}")]);
        assert_eq!(out.lines().collect::<Vec<_>>(), want.lines().collect::<Vec<_>>(), "{stem}: {err}");
    }
}

#[test]
fn a_template_cfn_lint_dies_on_stops_the_run_unless_keep_going() {
    let good = std::fs::read_to_string(format!("{}/webfunction.out", dir())).unwrap();
    let (out, err, code) = run(&["-f", "parseable", "webfunction.yaml", "raise_resources_null.yaml"]);
    assert_eq!((out.as_str(), code), ("", 1), "as cfn-lint: one such file hides every finding");
    assert!(err.contains("raise_resources_null.yaml"), "{err}");
    let (out, err, code) = run(&["--keep-going", "-f", "parseable", "raise_resources_null.yaml", "webfunction.yaml"]);
    assert_eq!(out.lines().collect::<Vec<_>>(), good.lines().collect::<Vec<_>>());
    assert_eq!(code, 2 | 32);
    assert!(err.contains("Skipped raise_resources_null.yaml (--keep-going)"), "{err}");
}

/// cfn-lint on Windows loads E3682, which lowers `Engine` in the template, before E3707; on Linux after it.
#[test]
fn a_lowered_engine_follows_the_rule_order_of_the_system() {
    let count = |os: &str| run(&["--cfn-lint-os", os, "-f", "parseable", "engine_in_capitals.yaml"]).0.lines().filter(|l| l.contains(":E3707:")).count();
    assert_eq!((count("linux"), count("windows")), (1, 2));
}
