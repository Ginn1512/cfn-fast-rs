//! Configuration files, layers and the remaining flags against cfn-lint 1.61.0. Each tests/cfg/<case>/ holds `args`,
//! `code`, `out` (what cfn-lint printed on stdout) and the files of the run: `work/` is the current directory, `home/`
//! is HOME, `copy` lists `name=corpus path` files copied from corpus/, `env` and `stdin` are optional. Stdout and the
//! exit code must match byte for byte; stderr is only checked where cfn-lint's wording is stable (log lines).
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    if !from.is_dir() {
        return;
    }
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if src.is_dir() {
            copy_dir(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// `echo a b 'c d'` style words, like the shell that produced the case.
fn shell_split(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut has) = (Vec::new(), String::new(), None, false);
    for c in s.trim().chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[test]
fn config_files_and_flags_match_cfn_lint() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut cases: Vec<_> = std::fs::read_dir(format!("{root}/tests/cfg")).unwrap().flatten().map(|e| e.path()).collect();
    cases.sort();
    assert!(cases.len() >= 100, "cases missing: {}", cases.len());
    let mut wrong = Vec::new();
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let tmp = std::env::temp_dir().join(format!("cfnrs-cfg-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        copy_dir(&case.join("work"), &tmp.join("work"));
        copy_dir(&case.join("home"), &tmp.join("home"));
        if let Ok(list) = std::fs::read_to_string(case.join("copy")) {
            for l in list.lines() {
                let (dst, src) = l.split_once('=').unwrap();
                std::fs::copy(format!("{root}/corpus/{src}"), tmp.join("work").join(dst)).unwrap();
            }
        }
        let args = shell_split(&std::fs::read_to_string(case.join("args")).unwrap());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cfnrs"));
        cmd.args(&args).current_dir(tmp.join("work")).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", tmp.join("home"));
        // the system whose cfn-lint output the cases hold (CI: `linux` on every runner)
        if let Ok(os) = std::env::var("CFNRS_CFN_LINT_OS") {
            cmd.env("CFNRS_CFN_LINT_OS", os);
        }
        for l in std::fs::read_to_string(case.join("env")).unwrap_or_default().lines() {
            let (k, v) = l.split_once('=').unwrap();
            cmd.env(k, v);
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&std::fs::read(case.join("stdin")).unwrap_or_default()).unwrap();
        let out = child.wait_with_output().unwrap();
        let cwd = tmp.join("work").to_string_lossy().into_owned();
        // macOS: the temporary directory `/var/...` is a link to `/private/var/...`, which `getcwd` returns
        // (Windows: `canonicalize` adds `\\?\` and gives the long name where the temp path has `RUNNER~1`)
        let real = std::fs::canonicalize(tmp.join("work")).map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string()).unwrap_or_else(|_| cwd.clone());
        let got = String::from_utf8_lossy(&out.stdout).replace(&real, "@CWD@").replace(&cwd, "@CWD@");
        let want = std::fs::read_to_string(case.join("out")).unwrap();
        let code: i32 = std::fs::read_to_string(case.join("code")).unwrap().trim().parse().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let log_ok = (code != 32 || err.contains("Regions [") && err.contains("] are unsupported. Supported regions are ['af-south-1'"))
            && (!args.iter().any(|a| a == "-I") || err.contains("cfnlint.runner.template.runner - INFO - Run scan of template "));
        if got != want || out.status.code() != Some(code) || !log_ok {
            eprintln!("{name}: got {got:?} (exit {:?}), want {want:?} (exit {code})", out.status.code());
            wrong.push(name);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
    assert!(wrong.is_empty(), "differs from cfn-lint: {wrong:?}");
}
