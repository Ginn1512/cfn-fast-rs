//! Command line and output formats against cfn-lint 1.61.0: each tests/cli/*.txt holds the arguments, the exit code and
//! the exact stdout that cfn-lint printed (run in a copy of corpus/). Every byte must match.
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn every_case_matches_cfn_lint_byte_for_byte() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut names: Vec<_> = std::fs::read_dir(format!("{root}/tests/cli")).unwrap().flatten().map(|e| e.path()).collect();
    names.sort();
    assert!(names.len() >= 30, "cases missing");
    let mut wrong = Vec::new();
    for path in &names {
        let raw = std::fs::read(path).unwrap();
        let split = raw.windows(5).position(|w| w == b"\n---\n").unwrap();
        let head = String::from_utf8(raw[..split].to_vec()).unwrap();
        let want = &raw[split + 5..];
        let field = |k: &str| head.lines().find_map(|l| l.strip_prefix(k)).unwrap().trim().to_string();
        let args = shell_split(&field("args: "));
        let stdin = field("stdin:");
        let code: i32 = field("code:").parse().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_cfnrs"))
            .args(&args)
            .current_dir(format!("{root}/corpus"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = match stdin.as_str() {
            "" | "empty" => Vec::new(),
            f => std::fs::read(format!("{root}/corpus/{f}")).unwrap(),
        };
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let out = child.wait_with_output().unwrap();
        if out.stdout != want || out.status.code() != Some(code) {
            wrong.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert!(wrong.is_empty(), "differs from cfn-lint: {wrong:?}");
}

/// The few quoting forms the case files use: plain words and `'single quoted'` words.
fn shell_split(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

#[test]
fn glob_patterns_are_expanded_by_the_program_not_the_shell() {
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-L", "templates/bad/dup*.yaml"]).current_dir(format!("{}/corpus", env!("CARGO_MANIFEST_DIR"))).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "templates/bad/duplicate.yaml\n");
}

#[test]
fn output_file_gets_the_text_without_a_final_newline() {
    let root = env!("CARGO_MANIFEST_DIR");
    let file = std::env::temp_dir().join(format!("cfnrs-out-{}.txt", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "quiet", "--output-file", file.to_str().unwrap(), "templates/bad/string.yaml"]).current_dir(format!("{root}/corpus")).output().unwrap();
    assert!(out.stdout.is_empty() && out.status.code() == Some(2));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "E0000: Parsing error found when parsing the template templates/bad/string.yaml:1");
    let _ = std::fs::remove_file(file);
}

/// The commands of the README's "Use" section, as printed: one of them wrote its report with `-o`, which is `--override-spec`.
#[test]
fn the_commands_of_the_readme_run() {
    let root = env!("CARGO_MANIFEST_DIR");
    let readme = std::fs::read_to_string(format!("{root}/README.md")).unwrap().replace('\r', "");
    let section = readme.split("\n## Use\n").nth(1).unwrap().split("\n```\n").next().unwrap();
    let commands: Vec<_> = section.lines().filter_map(|l| l.strip_prefix("cfnrs ")).collect();
    assert!(commands.len() >= 3, "{commands:?}");
    let dir = std::env::temp_dir().join(format!("cfnrs-readme-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("templates/sub")).unwrap();
    for to in ["template.yaml", "templates/sub/a.yaml"] {
        std::fs::copy(format!("{root}/corpus/templates/good/generic.yaml"), dir.join(to)).unwrap();
    }
    for line in commands {
        let args: Vec<_> = shell_split(line.split('#').next().unwrap()).iter().map(|a| a.trim_matches('"').to_string()).collect();
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(&args).current_dir(&dir).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "cfnrs {line}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    assert!(std::fs::metadata(dir.join("results.sarif")).unwrap().len() > 0);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Python writes `\r\n` on Windows for the rule list and the help too, not only for findings.
#[test]
fn lists_and_help_end_their_lines_as_windows_does() {
    let run = |os: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["--cfn-lint-os", os]).args(args).current_dir(format!("{}/corpus", env!("CARGO_MANIFEST_DIR"))).output().unwrap();
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };
    for args in [&["-l"][..], &["-L", "templates/bad/dup*.yaml"], &["-f", "nonsense", "templates/bad/duplicate.yaml"]] {
        let (linux, windows) = (run("linux", args), run("windows", args));
        assert!(linux.contains('\n') && !linux.contains('\r'), "{args:?}");
        assert_eq!(windows.replace('\\', "/"), linux.replace('\\', "/").replace('\n', "\r\n"), "{args:?}");
    }
}

/// A single `-` asks for standard input, wherever templates are named (cfn-lint: `if filenames == ["-"]`).
#[test]
fn a_dash_is_standard_input() {
    let bad = std::fs::read(format!("{}/corpus/templates/bad/duplicate.yaml", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let run = |args: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "parseable"]).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&bad).unwrap();
        let out = child.wait_with_output().unwrap();
        (String::from_utf8(out.stdout).unwrap(), out.status.code())
    };
    let piped = run(&[]);
    assert!(piped.0.contains("E0000"), "{piped:?}");
    for args in [&["-"][..], &["-t", "-"], &["--", "-"]] {
        assert_eq!(run(args), piped, "{args:?}");
    }
}

/// A report that cannot be written fails the run: a pipeline must not go on as if it were there.
#[test]
fn an_output_file_that_cannot_be_written_is_an_error() {
    let dir = std::env::temp_dir().join(format!("cfnrs-no-such-folder-{}", std::process::id())).join("report.json");
    let out = Command::new(env!("CARGO_BIN_EXE_cfnrs")).args(["-f", "json", "--output-file", dir.to_str().unwrap(), "templates/good/generic.yaml"]).current_dir(format!("{}/corpus", env!("CARGO_MANIFEST_DIR"))).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot write"), "{out:?}");
}
