//! The command line of cfn-lint: argparse's parsing (Python 3.13), configuration layers, template discovery, exit codes.
use crate::rules_params;
use crate::format::{self, Match};
use crate::load::{self, Kind, Node, Pos};
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::{IsTerminal, Read, Write};

/// Standard output as Python writes it: `\r\n` for `\n` on Windows (crate::osmode). A reader that has closed the pipe is
/// fine (`cfnrs -l | head`), a full disk is not. Everything below that prints goes through these two.
macro_rules! print {
    ($($t:tt)*) => {{
        let mut o = std::io::stdout().lock();
        if let Err(e) = write!(o, "{}", crate::osmode::text(&format!($($t)*))).and_then(|()| o.flush())
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            eprintln!("cfnrs: cannot write the output: {e}");
            std::process::exit(1);
        }
    }};
}
macro_rules! println {
    ($($t:tt)*) => { print!("{}\n", format_args!($($t)*)) };
}

const HELP: &str = include_str!("../data/help.txt");
// The one deliberate difference from cfn-lint's output: cfnrs says what it is, and which cfn-lint it reproduces.
const VERSION: &str = concat!("cfnrs ", env!("CARGO_PKG_VERSION"), " (answers as cfn-lint 1.64.0)");

#[derive(Clone, Copy, PartialEq)]
enum N {
    Zero,
    One,
    Plus,
}

/// (option strings, dest, arguments, comma-separated values, exclusive group)
struct Opt(&'static [&'static str], &'static str, N, bool, u8);

const OPTS: &[Opt] = &[
    Opt(&["-h", "--help"], "help", N::Zero, false, 0),
    Opt(&["-t", "--template"], "template_alt", N::Plus, false, 1),
    Opt(&["-b", "--ignore-bad-template"], "ignore_bad_template", N::Zero, false, 0),
    Opt(&["--ignore-templates"], "ignore_templates", N::Plus, false, 0),
    Opt(&["--deployment-files"], "deployment_files", N::Plus, false, 1),
    Opt(&["--parameters"], "parameters", N::Plus, false, 0),
    Opt(&["--parameter-files"], "parameter_files", N::Plus, false, 1),
    Opt(&["-D", "--debug"], "debug", N::Zero, false, 0),
    Opt(&["-I", "--info"], "info", N::Zero, false, 0),
    Opt(&["-f", "--format"], "format", N::One, false, 0),
    Opt(&["-l", "--list-rules"], "listrules", N::Zero, false, 0),
    Opt(&["-L", "--list-templates"], "listtemplates", N::Zero, false, 0),
    Opt(&["-r", "--regions"], "regions", N::Plus, true, 0),
    Opt(&["-a", "--append-rules"], "append_rules", N::Plus, true, 0),
    Opt(&["-i", "--ignore-checks"], "ignore_checks", N::Plus, true, 0),
    Opt(&["-c", "--include-checks"], "include_checks", N::Plus, true, 0),
    Opt(&["-m", "--mandatory-checks"], "mandatory_checks", N::Plus, true, 0),
    Opt(&["-e", "--include-experimental"], "include_experimental", N::Zero, false, 0),
    Opt(&["-x", "--configure-rule"], "configure_rules", N::Plus, false, 0),
    Opt(&["--config-file"], "config_file", N::One, false, 0),
    Opt(&["-z", "--custom-rules"], "custom_rules", N::One, false, 0),
    Opt(&["-o", "--override-spec"], "override_spec", N::One, false, 0),
    Opt(&["-g", "--build-graph"], "build_graph", N::Zero, false, 0),
    Opt(&["-s", "--registry-schemas"], "registry_schemas", N::Plus, true, 0),
    Opt(&["-v", "--version"], "version", N::Zero, false, 0),
    Opt(&["-u", "--update-specs"], "update_specs", N::Zero, false, 0),
    Opt(&["-p", "--patch-specs"], "patch_specs", N::Zero, false, 0),
    Opt(&["--update-documentation"], "update_documentation", N::Zero, false, 0),
    Opt(&["--update-iam-policies"], "update_iam_policies", N::Zero, false, 0),
    Opt(&["--output-file"], "output_file", N::One, false, 0),
    Opt(&["--merge-configs"], "merge_configs", N::Zero, false, 0),
    Opt(&["--non-zero-exit-code"], "non_zero_exit_code", N::One, false, 0),
    Opt(&["--force"], "force", N::Zero, false, 0),
];

const FORMATS: [&str; 6] = ["quiet", "parseable", "json", "junit", "pretty", "sarif"];
const LEVELS: [&str; 4] = ["informational", "warning", "error", "none"];

/// Why parsing stopped.
pub enum Stop {
    /// Help text to stderr, message, exit 1 (argparse's `error`).
    Error(String),
    /// Help to stdout, exit 1 (cfn-lint's own `print_help(); exit(1)`).
    Help1,
    /// Help to stdout, exit 0.
    Help0,
    Version,
}

#[derive(Default, Clone)]
pub struct Args {
    pub positional: Vec<String>,
    lists: Vec<(&'static str, Vec<String>)>,
    flags: BTreeSet<&'static str>,
    scalars: Vec<(&'static str, String)>,
    /// One entry per `--parameters` option: each is one `ParameterSet`.
    param_groups: Vec<Vec<String>>,
}

impl Args {
    fn list(&self, dest: &str) -> Vec<String> {
        self.lists.iter().find(|(d, _)| *d == dest).map(|(_, v)| v.clone()).unwrap_or_default()
    }
    fn flag(&self, dest: &str) -> bool {
        self.flags.contains(dest)
    }
    fn scalar(&self, dest: &str) -> Option<&str> {
        self.scalars.iter().rev().find(|(d, _)| *d == dest).map(|(_, v)| v.as_str())
    }
}

enum Tok {
    Positional,
    Unknown,
    Opt(usize, String, Option<String>),
}

fn lookup(name: &str) -> Option<usize> {
    OPTS.iter().position(|o| o.0.contains(&name))
}

fn is_negative_number(s: &str) -> bool {
    let Some(r) = s.strip_prefix('-') else { return false };
    if !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match r.split_once('.') {
        Some((a, b)) => a.bytes().all(|c| c.is_ascii_digit()) && !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

fn classify(arg: &str) -> Result<Tok, Stop> {
    if !arg.starts_with('-') || arg.len() == 1 {
        return Ok(Tok::Positional);
    }
    if let Some(i) = lookup(arg) {
        return Ok(Tok::Opt(i, arg.to_string(), None));
    }
    if let Some((name, val)) = arg.split_once('=')
        && let Some(i) = lookup(name)
    {
        return Ok(Tok::Opt(i, name.to_string(), Some(val.to_string())));
    }
    let mut found: Vec<(usize, String, Option<String>)> = Vec::new();
    for (i, o) in OPTS.iter().enumerate() {
        for &name in o.0 {
            if arg.starts_with("--") {
                let (prefix, explicit) = match arg.split_once('=') {
                    Some((p, e)) => (p, Some(e.to_string())),
                    None => (arg, None),
                };
                if name.starts_with(prefix) {
                    found.push((i, name.to_string(), explicit));
                }
            } else {
                let (short, rest) = arg.split_at(2.min(arg.len()).min(if arg.is_char_boundary(2) { 2 } else { 0 }));
                if name == short {
                    found.push((i, name.to_string(), Some(rest.to_string())));
                } else if name.starts_with(arg) {
                    found.push((i, name.to_string(), None));
                }
            }
        }
    }
    if found.len() > 1 {
        let names: Vec<String> = found.iter().map(|f| f.1.clone()).collect();
        return Err(Stop::Error(format!("ambiguous option: {} could match {}", arg.split('=').next().unwrap_or(arg), names.join(", "))));
    }
    if let Some((i, n, e)) = found.pop() {
        return Ok(Tok::Opt(i, n, e));
    }
    if is_negative_number(arg) || arg.contains(' ') {
        return Ok(Tok::Positional);
    }
    Ok(Tok::Unknown)
}

fn dest_name(o: &Opt) -> String {
    o.0.join("/")
}

fn set_value(a: &mut Args, o: &Opt, vals: Vec<String>) -> Result<(), Stop> {
    let dest = o.1;
    let err = |m: String| Stop::Error(format!("argument {}: {m}", dest_name(o)));
    let mut vals = vals;
    if dest == "format" || dest == "non_zero_exit_code" {
        let choices: &[&str] = if dest == "format" { &FORMATS } else { &LEVELS };
        if !choices.contains(&vals[0].as_str()) {
            let list: Vec<String> = choices.iter().map(|c| format!("'{c}'")).collect();
            return Err(err(format!("invalid choice: {} (choose from {})", load::py_repr(&vals[0]), list.join(", "))));
        }
    }
    match o.2 {
        N::Zero => {
            a.flags.insert(OPTS.iter().find(|x| x.1 == dest).map(|x| x.1).unwrap_or(""));
        }
        N::One => {
            let v = vals.remove(0);
            a.scalars.push((o.1, v));
        }
        N::Plus => {
            if dest == "parameters" || dest == "configure_rules" {
                let ok = vals.iter().all(|v| if dest == "parameters" { v.contains('=') } else { v.split(',').all(|c| c.split(':').nth(1).is_some_and(|r| r.contains('='))) });
                if !ok {
                    return Err(Stop::Help1);
                }
            }
            let mut out = Vec::new();
            if dest == "parameters" {
                a.param_groups.push(vals.clone());
            }
            for v in vals {
                if o.3 {
                    out.extend(v.split(',').map(str::to_string));
                } else {
                    out.push(v);
                }
            }
            match a.lists.iter_mut().find(|(d, _)| *d == dest) {
                Some((_, l)) => l.extend(out),
                None => a.lists.push((o.1, out)),
            }
        }
    }
    Ok(())
}

/// argparse's `parse_args`, with cfn-lint's parser.
pub fn parse(argv: &[String]) -> Result<Args, Stop> {
    let mut toks: Vec<Tok> = Vec::new();
    let mut after_dd = false;
    let mut pattern: Vec<char> = Vec::new();
    for s in argv {
        if after_dd {
            toks.push(Tok::Positional);
            pattern.push('A');
        } else if s == "--" {
            after_dd = true;
            toks.push(Tok::Positional);
            pattern.push('-');
        } else {
            let t = classify(s)?;
            pattern.push(if matches!(t, Tok::Positional) { 'A' } else { 'O' });
            toks.push(t);
        }
    }
    let mut a = Args::default();
    let mut extras: Vec<String> = Vec::new();
    let mut positional_done = false;
    let mut seen_groups: Vec<(u8, &'static Opt)> = Vec::new();
    let max_opt = toks.iter().rposition(|t| !matches!(t, Tok::Positional)).map_or(-1i64, |i| i as i64);
    let mut start = 0usize;

    // the run of positional strings from `at` (a leading `--` is dropped, the first one only)
    let consume_pos = |at: usize, a: &mut Args, done: &mut bool| -> usize {
        if *done {
            return at;
        }
        let mut end = at;
        while end < pattern.len() && pattern[end] != 'O' {
            end += 1;
        }
        let mut v: Vec<String> = argv[at..end].to_vec();
        if let Some(p) = pattern[at..end].iter().position(|c| *c == '-') {
            v.remove(p);
        }
        a.positional = v;
        *done = true;
        end
    };

    while (start as i64) <= max_opt {
        let mut next = start;
        while (next as i64) <= max_opt && matches!(toks[next], Tok::Positional) {
            next += 1;
        }
        if start != next {
            let e = consume_pos(start, &mut a, &mut positional_done);
            if e > start {
                start = e;
                continue;
            }
        }
        if matches!(toks[start], Tok::Positional) {
            extras.extend(argv[start..next].iter().cloned());
            start = next;
        }
        // consume_optional
        let Tok::Opt(i, name, explicit) = &toks[start] else {
            extras.push(argv[start].clone());
            start += 1;
            continue;
        };
        let (mut o, mut name, mut explicit) = (&OPTS[*i], name.clone(), explicit.clone());
        let mut zero_actions: Vec<&Opt> = Vec::new();
        let mut stop = start + 1;
        let mut values: Vec<String> = Vec::new();
        loop {
            if let Some(e) = explicit.take() {
                if o.2 == N::Zero {
                    if name.starts_with("--") || e.is_empty() && !name.starts_with("--") && false {
                        return Err(Stop::Error(format!("argument {}: ignored explicit argument {}", dest_name(o), load::py_repr(&e))));
                    }
                    zero_actions.push(o);
                    let mut chars = e.chars();
                    let c = chars.next().unwrap_or('\0');
                    let next_name = format!("-{c}");
                    match lookup(&next_name) {
                        Some(j) if !e.is_empty() => {
                            o = &OPTS[j];
                            name = next_name;
                            let rest: String = chars.collect();
                            explicit = if rest.is_empty() { None } else { Some(rest) };
                            continue;
                        }
                        _ => return Err(Stop::Error(format!("argument {}: ignored explicit argument {}", dest_name(o), load::py_repr(&e)))),
                    }
                }
                values = vec![e];
                break;
            }
            let _ = &name;
            match o.2 {
                N::Zero => break,
                N::One | N::Plus => {
                    let mut k = stop;
                    let mut vs = Vec::new();
                    // `(A)` / `(A+)`: Python 3.13's argparse drops `-` (a `--`) from an optional's nargs pattern, so
                    // `-t -- x.yaml` is "expected at least one argument" and `-t a -- b` stops at the `--`
                    if k < pattern.len() && pattern[k] == 'A' {
                        let first = k;
                        vs.push(argv[k].clone());
                        k += 1;
                        while k < pattern.len() && o.2 == N::Plus && pattern[k] == 'A' {
                            vs.push(argv[k].clone());
                            k += 1;
                        }
                        let _ = first;
                        stop = k;
                        values = vs;
                    } else {
                        let what = if o.2 == N::One { "expected one argument" } else { "expected at least one argument" };
                        return Err(Stop::Error(format!("argument {}: {what}", dest_name(o))));
                    }
                }
            }
            break;
        }
        for z in zero_actions.iter().chain(Some(&o)) {
            let z: &'static Opt = OPTS.iter().find(|x| x.1 == z.1).unwrap();
            if z.4 != 0 {
                if let Some((_, other)) = seen_groups.iter().find(|(g, p)| *g == z.4 && p.1 != z.1) {
                    return Err(Stop::Error(format!("argument {}: not allowed with argument {}", dest_name(z), dest_name(other))));
                }
                seen_groups.push((z.4, z));
            }
            match z.1 {
                "help" => return Err(Stop::Help0),
                "version" => return Err(Stop::Version),
                _ => {}
            }
            if z.2 == N::Zero {
                set_value(&mut a, z, vec![])?;
            }
        }
        if o.2 != N::Zero {
            set_value(&mut a, o, values)?;
        }
        start = stop;
    }
    let e = consume_pos(start, &mut a, &mut positional_done);
    extras.extend(argv[e..].iter().cloned());
    if !extras.is_empty() {
        return Err(Stop::Error(format!("unrecognized arguments: {}", extras.join(" "))));
    }
    Ok(a)
}

// ---------------------------------------------------------------------------------------------------------------
// glob

fn wild(p: &[char], s: &[char]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some(('*', r)) => (0..=s.len()).any(|i| wild(r, &s[i..])),
        Some(('?', r)) => !s.is_empty() && wild(r, &s[1..]),
        Some(('[', r)) => {
            let Some(close) = r.iter().skip(1).position(|c| *c == ']').map(|i| i + 1) else { return !s.is_empty() && s[0] == '[' && wild(r, &s[1..]) };
            if s.is_empty() {
                return false;
            }
            let mut set = &r[..close];
            let neg = set.first() == Some(&'!');
            if neg {
                set = &set[1..];
            }
            let mut hit = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == '-' {
                    hit |= set[i] <= s[0] && s[0] <= set[i + 2];
                    i += 3;
                } else {
                    hit |= set[i] == s[0];
                    i += 1;
                }
            }
            hit != neg && wild(&r[close + 1..], &s[1..])
        }
        Some((c, r)) => !s.is_empty() && s[0] == *c && wild(r, &s[1..]),
    }
}

fn has_magic(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// `os.sep`: `\\` when answering as cfn-lint on Windows (`--cfn-lint-os windows`).
fn sep() -> char {
    if crate::osmode::windows() { '\\' } else { '/' }
}

/// The path to hand the file system: a Windows name (`g\\A.yaml`) answered on another system reads as `g/A.yaml`, so
/// that `--cfn-lint-os windows` behaves the same on Linux as on Windows itself.
fn fs_path(p: &str) -> std::borrow::Cow<'_, str> {
    if !cfg!(windows) && crate::osmode::windows() && p.contains('\\') { p.replace('\\', "/").into() } else { p.into() }
}

/// Whether a path ends with a separator (`/`, or `\\` too on Windows).
fn ends_sep(d: &str) -> bool {
    d.ends_with('/') || crate::osmode::windows() && d.ends_with('\\')
}

/// `walk` of `glob`: `top` is false for the directories `**` reaches below the one it starts in (Python's `_glob2`
/// yields the starting directory itself once, `pattern[:0]` joined to it, then `_rlistdir` the entries below).
fn walk(dir: &str, parts: &[&str], out: &mut Vec<String>, top: bool) {
    let join = |d: &str, n: &str| if d.is_empty() { n.to_string() } else if ends_sep(d) { format!("{d}{n}") } else { format!("{d}{}{n}", sep()) };
    let Some((first, rest)) = parts.split_first() else { return };
    let listing = |d: &str| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(if d.is_empty() { ".".into() } else { fs_path(d) }.as_ref()).map(|r| r.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        v.sort();
        v
    };
    if *first == "**" {
        // zero or more directories; hidden entries are skipped. `g/**` has `g/` itself (lab 09/12: cfn-lint reports
        // E0000 for the directory `g`)
        if rest.is_empty() && top && !dir.is_empty() {
            out.push(join(dir, ""));
        }
        walk(dir, rest, out, true);
        for n in listing(dir) {
            let p = join(dir, &n);
            if !n.starts_with('.') && std::fs::metadata(fs_path(&p).as_ref()).is_ok_and(|m| m.is_dir()) {
                walk(&p, parts, out, false);
            }
        }
        if rest.is_empty() {
            for n in listing(dir) {
                if !n.starts_with('.') {
                    out.push(join(dir, &n));
                }
            }
        }
        return;
    }
    if !has_magic(first) {
        let p = join(dir, first);
        if rest.is_empty() {
            if std::fs::symlink_metadata(fs_path(&p).as_ref()).is_ok() {
                out.push(p);
            }
        } else if std::fs::metadata(fs_path(&p).as_ref()).is_ok_and(|m| m.is_dir()) {
            walk(&p, rest, out, true);
        }
        return;
    }
    // `fnmatch.filter` compares `os.path.normcase` of both sides: lower case on Windows
    let fold = |x: &str| -> Vec<char> { if crate::osmode::windows() { x.to_lowercase().chars().collect() } else { x.chars().collect() } };
    let pat: Vec<char> = fold(first);
    for n in listing(dir) {
        if n.starts_with('.') && !first.starts_with('.') {
            continue;
        }
        if !wild(&pat, &fold(&n)) {
            continue;
        }
        let p = join(dir, &n);
        if rest.is_empty() {
            out.push(p);
        } else if std::fs::metadata(fs_path(&p).as_ref()).is_ok_and(|m| m.is_dir()) {
            walk(&p, rest, out, true);
        }
    }
}

/// Python's `glob.glob(pattern, recursive=True)`, close enough for file names.
fn glob(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    if pattern.is_empty() {
        return out;
    }
    let win = crate::osmode::windows();
    let (root, body) = match pattern.strip_prefix('/').or_else(|| pattern.strip_prefix('\\').filter(|_| win)) {
        Some(b) => (if win { "\\" } else { "/" }, b),
        None => ("", pattern),
    };
    let mut parts: Vec<&str> = if win { body.split(['/', '\\']).collect() } else { body.split('/').collect() };
    let trailing = parts.last() == Some(&"");
    if trailing {
        parts.pop();
    }
    parts.retain(|p| !p.is_empty());
    if parts.is_empty() {
        if !root.is_empty() {
            out.push(root.to_string());
        }
        return out;
    }
    walk(root, &parts, &mut out, true);
    if trailing {
        out.retain(|p| std::fs::metadata(fs_path(p).as_ref()).is_ok_and(|m| m.is_dir()));
        for p in &mut out {
            p.push(sep());
        }
    }
    out
}

/// `str(WindowsPath(x))`: either separator, joined by `\\`; a drive (`C:`) and a root kept, `.` parts dropped.
fn norm_win(p: &str) -> String {
    let (drive, rest) = match p.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => (&p[..2], &p[2..]),
        _ => ("", p),
    };
    let root = if rest.starts_with(['/', '\\']) { "\\" } else { "" };
    let parts: Vec<&str> = rest.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
    let body = parts.join("\\");
    if drive.is_empty() && root.is_empty() && body.is_empty() { ".".to_string() } else { format!("{drive}{root}{body}") }
}

/// `str(Path(x))`.
fn norm(p: &str) -> String {
    let abs = p.starts_with('/');
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    let body = parts.join("/");
    let body = if abs && p.starts_with("//") && !p.starts_with("///") { format!("/{body}") } else { body };
    match (abs, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".to_string(),
        (false, false) => body,
    }
}
// ---------------------------------------------------------------------------------------------------------------
// configuration: cfn-lint's ConfigMixIn (command line > Metadata of the template > .cfnlintrc files)

/// A value of one layer: Python's list, bool, str or dict (`configure_rules`).
#[derive(Clone, Debug, PartialEq)]
enum V {
    B(bool),
    S(String),
    L(Vec<String>),
    D(Vec<(String, Vec<(String, String)>)>),
}

fn truthy(v: &V) -> bool {
    match v {
        V::B(b) => *b,
        V::S(s) => !s.is_empty(),
        V::L(l) => !l.is_empty(),
        V::D(d) => !d.is_empty(),
    }
}

type Layer = Vec<(&'static str, V)>;

fn layer_get(l: &Layer, key: &str) -> Option<V> {
    l.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
}

/// The regions cfn-lint 1.61.0 knows (`cfnlint.helpers.REGIONS`), in its order.
const REGIONS: &[&str] = &[
    "af-south-1", "ap-east-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
    "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-west-1", "ca-central-1", "cn-north-1", "cn-northwest-1", "eu-central-1", "eu-central-2", "eu-north-1",
    "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2", "eu-west-3", "il-central-1", "me-south-1", "me-central-1", "mx-central-1", "sa-east-1", "us-east-1", "us-east-2", "us-gov-east-1",
    "us-gov-west-1", "us-west-1", "us-west-2", "us-iso-east-1", "us-iso-west-1", "us-isob-east-1", "us-isob-west-1", "us-isof-east-1", "us-isof-south-1", "eu-isoe-west-1", "eusc-de-east-1",
];

enum K {
    List,
    Bool,
    Str,
    Enum(&'static [&'static str]),
    Rules,
    Objs,
}

/// The properties of `data/CfnLintCli/config/schema.json`, in the order the validator walks them.
const SCHEMA: &[(&str, K)] = &[
    ("append_rules", K::List),
    ("configure_rules", K::Rules),
    ("custom_rules", K::Str),
    ("debug", K::Bool),
    ("deployment_files", K::List),
    ("format", K::Enum(&FORMATS)),
    ("ignore_bad_template", K::Bool),
    ("ignore_checks", K::List),
    ("ignore_templates", K::List),
    ("include_checks", K::List),
    ("include_experimental", K::Bool),
    ("mandatory_checks", K::List),
    ("merge_configs", K::Bool),
    ("non_zero_exit_code", K::Enum(&LEVELS)),
    ("output_file", K::Str),
    ("override_spec", K::Str),
    ("parameter_files", K::List),
    ("parameters", K::Objs),
    ("regions", K::List),
    ("registry_schemas", K::List),
    ("template_parameters", K::Objs),
    ("templates", K::List),
];

fn node_bool(n: &Node) -> Option<bool> {
    match &n.kind {
        Kind::Scalar { value, plain: true } => match value.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" => Some(true),
            "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// The JSON-schema type name of a loaded node.
fn node_type(n: &Node) -> &'static str {
    match &n.kind {
        Kind::Seq(_) => "array",
        Kind::Map(_) => "object",
        Kind::Scalar { value, .. } => {
            if n.as_str().is_some() {
                "string"
            } else if node_bool(n).is_some() {
                "boolean"
            } else if matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL") {
                "null"
            } else if value.replace('_', "").parse::<i64>().is_ok() || value.starts_with("0x") || value.starts_with("0o") {
                "integer"
            } else {
                "number"
            }
        }
    }
}

fn strings(n: &Node) -> Vec<String> {
    n.items().iter().filter_map(|i| i.as_str().map(str::to_string)).collect()
}

fn rules_dict(n: &Node) -> Vec<(String, Vec<(String, String)>)> {
    n.entries().iter().filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.entries().iter().filter_map(|(a, b)| Some((a.as_str()?.to_string(), load::py_str(b)))).collect()))).collect()
}

/// `validate_config` of the `.cfnlintrc` schema: the first error cfn-lint's validator finds, as the text it prints.
fn check_config(root: &Node) -> Result<Layer, String> {
    let terr = |path: &str, want: &str| format!("Invalid type for '{path}' in .cfnlintrc. Expected {want}");
    if !root.is_map() {
        return Err(terr("root", "object"));
    }
    if let Some(k) = root.entries().iter().filter_map(|(k, _)| k.as_str()).rfind(|k| !SCHEMA.iter().any(|(n, _)| n == k)) {
        return Err(format!("Invalid configuration key '{k}' in .cfnlintrc at {k}"));
    }
    let mut layer: Layer = Vec::new();
    for (name, kind) in SCHEMA {
        let Some(v) = root.get(name) else { continue };
        match kind {
            K::List => {
                if !v.is_seq() {
                    return Err(terr(name, "array"));
                }
                if let Some(i) = v.items().iter().position(|i| node_type(i) != "string") {
                    return Err(terr(&format!("{name}.{i}"), "string"));
                }
                layer.push((name, V::L(strings(v))));
            }
            K::Bool => {
                if node_type(v) != "boolean" {
                    return Err(terr(name, "boolean"));
                }
                layer.push((name, V::B(node_bool(v) == Some(true))));
            }
            K::Str => {
                if node_type(v) != "string" {
                    return Err(terr(name, "string"));
                }
                layer.push((name, V::S(v.as_str().unwrap_or("").to_string())));
            }
            K::Enum(choices) => {
                if !v.as_str().is_some_and(|s| choices.contains(&s)) {
                    let list: Vec<String> = choices.iter().map(|c| format!("'{c}'")).collect();
                    return Err(format!("Invalid configuration in .cfnlintrc at {name}: {} is not one of [{}]", load::py_str(v), list.join(", ")));
                }
                layer.push((name, V::S(v.as_str().unwrap_or("").to_string())));
            }
            K::Objs => {
                if !v.is_seq() {
                    return Err(terr(name, "array"));
                }
                if let Some(i) = v.items().iter().position(|i| !i.is_map()) {
                    return Err(terr(&format!("{name}.{i}"), "object"));
                }
            }
            K::Rules => {
                if !v.is_map() {
                    return Err(terr(name, "object"));
                }
                for (rk, rv) in v.entries() {
                    let rk = rk.as_str().unwrap_or("");
                    if !rv.is_map() {
                        return Err(terr(&format!("{name}.{rk}"), "object"));
                    }
                    for (ck, cv) in rv.entries() {
                        let ok_scalar = |n: &Node, t: &[&str]| t.contains(&node_type(n));
                        let ok = if cv.is_seq() { cv.items().iter().all(|i| ok_scalar(i, &["string"])) || cv.items().iter().all(|i| ok_scalar(i, &["integer"])) } else { ok_scalar(cv, &["string", "integer", "boolean"]) };
                        if !ok {
                            return Err(format!("Invalid configuration in .cfnlintrc at {name}.{rk}.{}: {} is not valid under any of the given schemas", ck.as_str().unwrap_or(""), load::py_str(cv)));
                        }
                    }
                }
                layer.push((name, V::D(rules_dict(v))));
            }
        }
    }
    Ok(layer)
}

/// `merge_config(user, project)`: the project layer wins, dicts merge key by key.
fn merge_layers(user: Layer, project: Layer) -> Layer {
    let mut out = user;
    for (k, pv) in project {
        match out.iter_mut().find(|(n, _)| *n == k) {
            Some((_, V::D(u))) if matches!(pv, V::D(_)) => {
                let V::D(p) = pv else { continue };
                for (rule, pc) in p {
                    match u.iter_mut().find(|(r, _)| *r == rule) {
                        Some((_, uc)) => {
                            for (cn, cv) in pc {
                                match uc.iter_mut().find(|(n, _)| *n == cn) {
                                    Some((_, v)) => *v = cv,
                                    None => uc.push((cn, cv)),
                                }
                            }
                        }
                        None => u.push((rule, pc)),
                    }
                }
            }
            Some((_, v)) => *v = pv,
            None => out.push((k, pv)),
        }
    }
    out
}

/// Reads one `.cfnlintrc`: nothing if the file is missing or empty, the error text if it is not valid.
fn read_config(path: &std::path::Path) -> Result<Option<Node>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match load::load_root(&text) {
        Ok(None) => Ok(None),
        Ok(Some(n)) => {
            let falsy = match &n.kind {
                Kind::Seq(s) => s.is_empty(),
                Kind::Map(m) => m.is_empty(),
                Kind::Scalar { value, plain } => !*plain && value.is_empty() || *plain && matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL" | "false" | "False" | "FALSE" | "0"),
            };
            Ok(if falsy { None } else { Some(n) })
        }
        Err(p) => Err(p.first().map(|p| p.message.clone()).unwrap_or_default()),
    }
}

fn load_layer(path: &std::path::Path) -> Result<(Layer, bool), String> {
    match read_config(path)? {
        None => Ok((Vec::new(), false)),
        Some(n) => {
            let has_cli_only = ["append_rules", "output_file"].iter().any(|k| n.get(k).is_some());
            Ok((check_config(&n)?, has_cli_only))
        }
    }
}

fn find_config(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    [".cfnlintrc", ".cfnlintrc.yaml", ".cfnlintrc.yml"].iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

/// `ConfigFileArgs`: `--config-file`, or `~/.cfnlintrc` merged under `./.cfnlintrc`.
fn load_file_layers(args: &Args) -> Result<Layer, String> {
    if let Some(custom) = args.scalar("config_file").filter(|c| !c.is_empty()) {
        return Ok(load_layer(std::path::Path::new(custom))?.0);
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).or_else(|| std::env::current_dir().ok()).unwrap_or_default();
    let user = find_config(&home);
    let user_layer = match &user {
        Some(p) => load_layer(p)?.0,
        None => Vec::new(),
    };
    let cwd = std::env::current_dir().unwrap_or_default();
    let project = find_config(&cwd);
    let (project_layer, cli_only) = match &project {
        Some(p) => load_layer(p)?,
        None => (Vec::new(), false),
    };
    if cli_only && let Some(p) = &project {
        let node = read_config(p).ok().flatten();
        let keys: Vec<String> = ["append_rules", "output_file"].iter().filter(|k| node.as_ref().is_some_and(|n| n.get(k).is_some())).map(|k| format!("'{k}'")).collect();
        // `Path.cwd() / name`: the separator is the one of the system cfn-lint runs on (`--cfn-lint-os`), not of the host
        let sep = if crate::osmode::windows() { "\\" } else { "/" };
        let shown = format!("{}{sep}{}", cwd.display(), p.file_name().map(|n| n.to_string_lossy()).unwrap_or_default());
        return Err(format!("{} cannot be set in {}; set it with a CLI flag, --config-file, or ~/.cfnlintrc", keys.join(", "), shown));
    }
    Ok(merge_layers(user_layer, project_layer))
}

pub struct Config {
    pub args: Args,
    file: Layer,
    tmpl: RefCell<Layer>,
    abort: Cell<bool>,
    /// The template that stopped the run is one cfn-lint dies on (exit 1), not an unknown region (exit 32).
    fatal: Cell<bool>,
    /// Worker threads keep their log lines here; the main thread prints them in file order (None: print at once).
    logbuf: RefCell<Option<String>>,
}

const BOOL_KEYS: [&str; 7] = ["debug", "info", "ignore_bad_template", "include_experimental", "merge_configs", "build_graph", "listtemplates"];
const STR_KEYS: [&str; 6] = ["format", "output_file", "custom_rules", "override_spec", "config_file", "non_zero_exit_code"];

impl Config {
    fn new(args: Args, file: Layer) -> Config {
        Config { args, file, tmpl: RefCell::new(Vec::new()), abort: Cell::new(false), fatal: Cell::new(false), logbuf: RefCell::new(None) }
    }

    /// A fresh copy for a worker thread: same command line and config file, no per-template state.
    fn fork(&self) -> Config {
        let c = Config::new(self.args.clone(), self.file.clone());
        *c.logbuf.borrow_mut() = Some(String::new());
        c
    }

    fn cli(&self, key: &str) -> V {
        let a = &self.args;
        if BOOL_KEYS.contains(&key) {
            V::B(a.flag(key))
        } else if STR_KEYS.contains(&key) {
            V::S(a.scalar(key).unwrap_or("").to_string())
        } else if key == "configure_rules" {
            let mut d: Vec<(String, Vec<(String, String)>)> = Vec::new();
            for item in a.list(key).iter().flat_map(|s| s.split(',')) {
                let (rule, rest) = item.split_once(':').unwrap_or((item, ""));
                let (name, val) = rest.split_once('=').unwrap_or((rest, ""));
                match d.iter_mut().find(|(r, _)| r == rule) {
                    Some((_, c)) => c.push((name.to_string(), val.to_string())),
                    None => d.push((rule.to_string(), vec![(name.to_string(), val.to_string())])),
                }
            }
            V::D(d)
        } else if key == "templates" {
            V::L(a.positional.clone())
        } else {
            V::L(a.list(key))
        }
    }

    /// `_get_argument_value`: the command line, then the template's Metadata, then the files.
    fn val(&self, key: &str, is_template: bool, is_file: bool) -> V {
        let cli = self.cli(key);
        let tmpl = layer_get(&self.tmpl.borrow(), key);
        let file = layer_get(&self.file, key);
        if key != "merge_configs" && self.merge() {
            match &cli {
                V::L(c) => {
                    let mut out = c.clone();
                    for v in [&tmpl, &file].into_iter().flatten() {
                        if let V::L(l) = v {
                            out.extend(l.iter().cloned());
                        }
                    }
                    return V::L(out);
                }
                V::D(c) => {
                    let mut out = c.clone();
                    for v in [&tmpl, &file].into_iter().flatten() {
                        if let V::D(d) = v {
                            for (rule, cfgs) in d {
                                match out.iter_mut().find(|(r, _)| r == rule) {
                                    Some((_, c)) => *c = cfgs.clone(),
                                    None => out.push((rule.clone(), cfgs.clone())),
                                }
                            }
                        }
                    }
                    return V::D(out);
                }
                _ => {}
            }
        }
        if truthy(&cli) {
            return cli;
        }
        if is_template && let Some(t) = tmpl.filter(truthy) {
            return t;
        }
        if is_file && let Some(f) = file.filter(truthy) {
            return f;
        }
        cli
    }

    fn merge(&self) -> bool {
        matches!(self.val("merge_configs", true, true), V::B(true))
    }
    fn list(&self, key: &str, t: bool, f: bool) -> Vec<String> {
        match self.val(key, t, f) {
            V::L(l) => l,
            _ => Vec::new(),
        }
    }
    fn flag(&self, key: &str, t: bool, f: bool) -> bool {
        matches!(self.val(key, t, f), V::B(true))
    }
    fn text(&self, key: &str, t: bool, f: bool) -> String {
        match self.val(key, t, f) {
            V::S(s) => s,
            _ => String::new(),
        }
    }

    /// `set_template_args`: what the template's `Metadata: cfn-lint: config` says (only for a template that is a mapping).
    fn set_template(&self, t: &Node) {
        let mut layer: Layer = Vec::new();
        let c = t.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config"));
        if let Some(c) = c {
            for (name, kind) in SCHEMA {
                let Some(v) = c.get(name) else { continue };
                match kind {
                    K::List if v.is_seq() => layer.push((name, V::L(strings(v)))),
                    K::Bool => {
                        if let Some(b) = node_bool(v) {
                            layer.push((name, V::B(b)));
                        }
                    }
                    K::Str if v.as_str().is_some() => layer.push((name, V::S(v.as_str().unwrap_or("").to_string()))),
                    K::Rules if v.is_map() => layer.push((name, V::D(rules_dict(v)))),
                    _ => {}
                }
            }
        }
        *self.tmpl.borrow_mut() = layer;
    }

    fn regions(&self) -> Vec<String> {
        let r = self.list("regions", true, true);
        if r.is_empty() {
            let default = std::env::var("AWS_DEFAULT_REGION").unwrap_or_else(|_| "us-east-1".to_string());
            vec![std::env::var("AWS_REGION").unwrap_or(default)]
        } else if r.iter().any(|x| x == "ALL_REGIONS") {
            REGIONS.iter().map(|s| s.to_string()).collect()
        } else {
            r
        }
    }

    fn rulecfg(&self) -> Rulecfg {
        let mut include = vec!["W".to_string(), "E".to_string()];
        include.extend(self.list("include_checks", true, true));
        Rulecfg { experimental: self.flag("include_experimental", true, true), ignore: self.list("ignore_checks", true, true), include, mandatory: self.list("mandatory_checks", false, true) }
    }

    fn format(&self) -> String {
        self.text("format", false, true)
    }

    fn level(&self) -> u8 {
        if self.flag("debug", false, true) {
            10
        } else if self.flag("info", false, false) {
            20
        } else {
            30
        }
    }

    /// A line of cfn-lint's log (stderr), if its level is on.
    fn log(&self, level: u8, module: &str, msg: &str) {
        if level < self.level() {
            return;
        }
        let name = match level {
            10 => "DEBUG",
            20 => "INFO",
            30 => "WARNING",
            _ => "ERROR",
        };
        let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let (days, rem) = ((d.as_secs() / 86400) as i64, d.as_secs() % 86400);
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        let line = format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02},{:03} - {module} - {name} - {msg}", rem / 3600, rem % 3600 / 60, rem % 60, d.subsec_millis());
        match self.logbuf.borrow_mut().as_mut() {
            Some(b) => {
                b.push_str(&line);
                b.push('\n');
            }
            None => eprintln!("{line}"),
        }
    }
}

struct Rulecfg {
    experimental: bool,
    ignore: Vec<String>,
    include: Vec<String>,
    mandatory: Vec<String>,
}

fn rule_enabled(id: &str, experimental_rule: bool, c: &Rulecfg) -> bool {
    if experimental_rule && !c.experimental {
        return false;
    }
    if !c.include.iter().any(|p| id.starts_with(p.as_str())) {
        return false;
    }
    if c.mandatory.iter().any(|p| id.starts_with(p.as_str())) {
        return true;
    }
    !c.ignore.iter().any(|p| !p.is_empty() && id.starts_with(p.as_str()))
}

fn lint_node(t: &Node, cfg: &Config, file: &Option<String>, used: &mut BTreeSet<&'static str>) -> Vec<Match> {
    let rc = cfg.rulecfg();
    if let V::D(d) = cfg.val("configure_rules", true, true) {
        crate::providers::set_rule_config(d);
    }
    let experimental: Vec<&str> = format::rules().filter(|r| r.experimental).map(|r| r.id).collect();
    let found =crate::rules::run_file(t, file.as_deref(), &|r| rule_enabled(r, experimental.contains(&r), &rc));
    // rules run only when the template got past the transform
    if !found.iter().any(|f| f.rule == "E0001") {
        if cfg.flag("build_graph", false, false)
            && let Some(dot) = crate::dot::for_template(t)
        {
            let path = format!("{}.dot", file.as_deref().filter(|f| !f.is_empty()).unwrap_or("cfn-lint"));
            if std::fs::write(&path, dot).is_ok() {
                cfg.log(20, "cfnlint.template.template", &format!("DOT representation of the graph written to {path}"));
            }
        }
        for r in format::rules() {
            if rule_enabled(r.id, r.experimental, &rc) {
                used.insert(r.id);
            }
        }
    }
    let mut out: Vec<Match> = found.into_iter().map(|f| to_match(file, f.rule, f.message, f.start, f.end, f.path, f.parent)).collect();
    // cfn-lint's Transform.transform rebuilds the context after any non-empty `Transform` declaration
    // (template/transforms/transform.py: `cfn.context = create_context_for_template(cfn)`), which drops the parameter
    // sets of --parameters / --parameter-files / --deployment-files: E2900 then never fires
    let transformed = t.get("Transform").is_some_and(|x| !(x.is_seq() && x.items().is_empty()));
    if !out.iter().any(|m| m.rule == "E0001") && !transformed && rule_enabled("E2900", false, &rc) {
        for (f, source) in crate::rules_params::e2900(t) {
            out.push(to_match(&source.or_else(|| file.clone()), f.rule, f.message, f.start, f.end, f.path, f.parent));
        }
    }
    let custom = cfg.text("custom_rules", false, true);
    if !custom.is_empty() && !out.iter().any(|m| m.rule == "E0001") {
        for h in crate::custom_rules::run(t, &std::fs::read_to_string(&custom).unwrap_or_default()) {
            if rule_enabled(&h.rule, false, &rc) {
                out.push(to_match(file, &h.rule, h.message, h.start, h.end, None, None));
            }
        }
    }
    out
}

fn to_match(file: &Option<String>, rule: &str, message: String, s: Pos, e: Pos, path: Option<Vec<crate::rules::PathSeg>>, parent: Option<(String, usize)>) -> Match {
    Match { file: file.clone(), rule: rule.to_string(), message, start: (s.line, s.col), end: (e.line, e.col), path, parent }
}

/// Runs one template; a region cfn-lint does not know stops the whole run (`cfg.abort`).
fn lint_template(t: &Node, cfg: &Config, file: &Option<String>, used: &mut BTreeSet<&'static str>) -> Vec<Match> {
    if t.is_map() {
        cfg.set_template(t);
        cfg.log(20, "cfnlint.runner.template.runner", &format!("Run scan of template {}", file.as_deref().unwrap_or("None")));
        let mut bad: Vec<String> = Vec::new();
        for r in cfg.regions() {
            if !REGIONS.contains(&r.as_str()) && !bad.contains(&r) {
                bad.push(r);
            }
        }
        if !bad.is_empty() {
            let rep = |l: &[String]| format!("[{}]", l.iter().map(|s| load::py_repr(s)).collect::<Vec<_>>().join(", "));
            let all: Vec<String> = REGIONS.iter().map(|s| s.to_string()).collect();
            cfg.log(40, "cfnlint.runner.cli", &format!("Regions {} are unsupported. Supported regions are {}", rep(&bad), rep(&all)));
            if crate::osmode::keep_going() {
                // cfnrs `--keep-going`: this template only is skipped; the run goes on and exits with 32 added
                cfg.log(40, "cfnrs", &format!("Skipped {} (--keep-going)", file.as_deref().unwrap_or("None")));
                crate::osmode::skipped(true);
                return Vec::new();
            }
            cfg.abort.set(true);
            return Vec::new();
        }
        if graph_raises(t) {
            let name = file.as_deref().unwrap_or("-");
            if crate::osmode::keep_going() {
                cfg.log(40, "cfnrs", &format!("Skipped {name} (--keep-going): cfn-lint stops the whole run with a Python error on it"));
                crate::osmode::skipped(true);
                return Vec::new();
            }
            cfg.log(40, "cfnrs", &format!("cfn-lint 1.64.0 stops with a Python error on {name} (it cannot build the resource graph of a template with a Transform), so like cfn-lint nothing is reported and the exit code is 1; --keep-going skips this template and reports the others"));
            cfg.fatal.set(true);
            cfg.abort.set(true);
            return Vec::new();
        }
    }
    lint_node(t, cfg, file, used)
}

/// `Transform.transform` builds `Graph(cfn)` with no `try` around it (the one in `Template.__init__` has one): with a
/// non-empty `Transform` declaration, a template whose graph build raises (`Graph::build` gives `None`: a `Resources` or
/// `Parameters` section that is not a mapping, a brace in a label, a `Fn::Sub` that raises) ends cfn-lint's whole run
/// with a traceback, before any rule.
fn graph_raises(t: &Node) -> bool {
    let Some(decl) = t.get("Transform") else { return false };
    let names: Vec<&Node> = if decl.is_seq() { decl.items().iter().collect() } else { vec![decl] };
    if names.is_empty() {
        return false;
    }
    // the same order as `rules::run_file`: SAM `Globals` folded into the resources, then the language extensions
    let merged;
    let base = if names.iter().any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")) {
        merged = crate::graph::merge_globals(t);
        &merged
    } else {
        t
    };
    if crate::transform::applies(base) {
        // an expansion that fails returns its E0001 before the graph is built
        return crate::transform::apply(base).is_ok_and(|n| crate::graph::Graph::build(&n).is_none());
    }
    crate::graph::Graph::build(base).is_none()
}

fn lint_text(file: Option<String>, bytes: &[u8], cfg: &Config, bad_ok: bool, used: &mut BTreeSet<&'static str>) -> Vec<Match> {
    let e0 = |msg: String| vec![Match { file: file.clone(), rule: "E0000".into(), message: msg, start: (1, 1), end: (1, 2), path: None, parent: None }];
    let drop_e0 = |m: Vec<Match>| if bad_ok { m.into_iter().filter(|x| x.rule != "E0000" || x.message == "Template needs to be an object.").collect() } else { m };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return drop_e0(e0("Cannot read file contents: {filename}".to_string()));
    };
    match load::load(text) {
        Ok(Some(t)) => lint_template(&t, cfg, &file, used),
        Ok(None) => {
            let p = Pos { line: 1, col: 1 };
            lint_template(&Node { kind: Kind::Map(Vec::new()), start: p, end: p }, cfg, &file, used)
        }
        Err(problems) => drop_e0(
            problems
                .into_iter()
                .map(|p| {
                    // cfn-lint names piped input `-` when decoding fails and `` for a template that is not an object
                    let name = if file.is_some() { file.clone() } else if p.message == "Template needs to be an object." { Some(String::new()) } else { Some("-".to_string()) };
                    to_match(&name, "E0000", p.message, p.start, p.end, None, None)
                })
                .collect(),
        ),
    }
}

fn emit(cfg: &Config, mut m: Vec<Match>, templates: usize, used: &BTreeSet<&'static str>) -> i32 {
    m.sort_by(|a, b| (&a.file, a.start.0, &a.rule).cmp(&(&b.file, b.start.0, &b.rule)));
    if cfg.format() == "pretty" && m.iter().any(|x| x.file.is_none()) {
        // cfn-lint colours the file name `None` of a template read from stdin into `None` and then dies joining the lines
        eprintln!("TypeError: sequence item 0: expected str instance, NoneType found");
        return 1;
    }
    if let Some(text) = format::render(&cfg.format(), &m, templates, used) {
        let out = cfg.text("output_file", false, true);
        if out.is_empty() {
            println!("{text}");
        } else {
            if let Err(e) = std::fs::write(&out, crate::osmode::text(&text).as_bytes()) {
                eprintln!("cfnrs: cannot write {out}: {e}");
                return 1;
            }
        }
    }
    format::exit_code(&m, cfg.args.scalar("non_zero_exit_code").unwrap_or("informational"))
}

fn help_error(msg: &str) -> i32 {
    eprint!("{}", crate::osmode::text(&format!("{HELP}cfn-lint: error: {msg}\n")));
    1
}

fn not_yet(flag: &str) {
    eprintln!("cfnrs: {flag} is not supported yet");
}

/// A directory given to `--append-rules` holds Python rules: cfn-lint's `load_plugins` walks it and every
/// subdirectory (`os.walk`) and imports each file matching `[A-Za-z1-9]*.py` (so not `__init__.py` or `_x.py`).
fn python_rules_in(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    entries.flatten().any(|e| {
        let path = e.path();
        if path.is_dir() {
            return python_rules_in(&path);
        }
        let name = e.file_name();
        let name = name.to_string_lossy();
        name.ends_with(".py") && name.starts_with(|c: char| c.is_ascii_alphabetic() || ('1'..='9').contains(&c))
    })
}

/// `Runner.__init__`: rules to append, a custom rules file, registry schemas, a spec override. `Err` is the exit code.
fn runner_init(cfg: &Config) -> Result<(), i32> {
    let fail = |m: String| {
        eprintln!("{m}");
        Err(1)
    };
    let explicit = cfg.list("regions", false, true);
    crate::providers::set_run_regions(cfg.regions());
    if !explicit.iter().any(|r| r == "ALL_REGIONS") {
        crate::providers::set_cli_regions(explicit);
    }
    for p in cfg.list("append_rules", false, true) {
        if !p.is_empty() && !std::path::Path::new(&p).is_dir() {
            return fail(format!("Tried to append rules but got an error: No module named {}", load::py_repr(p.split('.').next().unwrap_or(""))));
        }
        // cfn-lint imports the Python rule classes in the directory; cfnrs cannot run Python, and saying nothing
        // would look like a clean result for those rules
        if python_rules_in(std::path::Path::new(&p)) {
            eprintln!("cfnrs: the Python rules in {p} (--append-rules) are not run by cfnrs; run cfn-lint for them");
        }
    }
    let custom = cfg.text("custom_rules", false, true);
    if !custom.is_empty() && !std::path::Path::new(&custom).exists() {
        return fail(format!("Tried to append rules but got an error: [Errno 2] No such file or directory: {}", load::py_repr(&custom)));
    }
    for dir in cfg.list("registry_schemas", false, true) {
        if let Err(e) = crate::providers::load_registry(&dir) {
            return fail(e);
        }
    }
    let spec = cfg.text("override_spec", false, true);
    if !spec.is_empty() {
        if !std::path::Path::new(&spec).exists() {
            return fail(format!("Override spec file not found: {spec}"));
        }
        // cfn-lint reads it as JSON, and stops on one that is not an object
        if !matches!(load::load_root(&std::fs::read_to_string(&spec).unwrap_or_default()), Ok(Some(n)) if n.is_map()) {
            return fail(format!("Override spec file {spec} is malformed"));
        }
        if let Err(e) = crate::providers::override_spec(&std::fs::read_to_string(&spec).unwrap_or_default(), &cfg.regions()) {
            return fail(e);
        }
    }
    Ok(())
}

/// What a newcomer needs before cfn-lint's help text, which cfnrs prints unchanged on stdout (it names `cfn-lint`
/// and leaves out cfnrs's own options). Only for a person at a terminal, and on stderr: the help on stdout stays
/// cfn-lint's byte for byte, and a script that captures stderr sees nothing new.
fn about() {
    if !std::io::stderr().is_terminal() {
        return;
    }
    eprint!(
        "cfnrs {}: cfn-lint 1.64.0 in Rust, same findings. The options below are cfn-lint's (read cfn-lint as cfnrs);\n\
         all work the same except the three --update-... options and Python rules in --append-rules.\n\
         cfnrs's own options (off by default):\n  \
         --hints               add a fix suggestion to findings, e.g. (did you mean 'Enabled'?)\n  \
         --extra-rules         also run cfnrs's own checks (rule ids W91xx)\n  \
         CFNRS_JOBS=N          environment variable: use at most N cores (default: all)\n\n",
        env!("CARGO_PKG_VERSION"),
    );
}

/// The whole command line; returns the exit code.
pub fn run(argv: &[String]) -> i32 {
    let args = match parse(argv) {
        Ok(a) => a,
        Err(Stop::Error(m)) => return help_error(&m),
        Err(Stop::Help1) => {
            print!("{HELP}");
            return 1;
        }
        Err(Stop::Help0) => {
            about();
            print!("{HELP}");
            return 0;
        }
        Err(Stop::Version) => {
            println!("{VERSION}");
            return 0;
        }
    };
    let file = match load_file_layers(&args) {
        Ok(l) => l,
        Err(m) => {
            println!("{m}");
            return 1;
        }
    };
    let cfg = Config::new(args, file);
    if let Err(code) = runner_init(&cfg) {
        return code;
    }
    // templates: -t wins over the positional ones, which win over the configuration file
    let (alt, pos, file_t) = (cfg.list("template_alt", false, false), cfg.list("templates", false, false), cfg.list("templates", false, true));
    let given: Vec<String> = if !alt.is_empty() {
        alt
    } else if !pos.is_empty() {
        pos
    } else {
        file_t
    };
    let bad_ok = cfg.flag("ignore_bad_template", true, true);
    let mut templates: Option<Vec<String>> = None;
    let mut cfg_error: Option<String> = None;
    // a single `-` asks for standard input
    if !given.is_empty() && given != ["-"] {
        let ignored: Vec<String> = glob_all(&cfg.list("ignore_templates", false, true), false, bad_ok, &mut None);
        let found = glob_all(&given, true, bad_ok, &mut cfg_error);
        templates = Some(found.into_iter().filter(|f| !ignored.contains(f)).collect());
    }
    if let Some(e) = cfg_error {
        if cfg.format() == "pretty" {
            eprintln!("ValueError: {e}"); // cfn-lint dies with a traceback here: it asks for len(config.templates) again
            return 1;
        }
        let m = Match { file: None, rule: "E0003".into(), message: e, start: (1, 1), end: (1, 1), path: None, parent: None };
        return emit(&cfg, vec![m], 1, &BTreeSet::new());
    }
    if cfg.args.flag("patch_specs") {
        cfg.log(30, "cfnlint.runner.cli", "--patch-specs is deprecated and no longer has any effect. Schemas are now sourced from the enhanced-schemas repository.");
        return 0;
    }
    if cfg.args.flag("update_specs") {
        not_yet("--update-specs");
        return 0;
    }
    if cfg.args.flag("update_iam_policies") {
        not_yet("--update-iam-policies");
        return 1;
    }
    if cfg.args.flag("update_documentation") {
        not_yet("--update-documentation");
        return 1;
    }
    if cfg.args.flag("listrules") {
        let text: Vec<String> = format::rules().map(|r| format!("{}: {}\n{}", r.id, r.short, r.description)).collect();
        println!("{}", text.join("\n"));
        return 0;
    }
    let templates = templates.filter(|t| !t.is_empty());
    if cfg.flag("listtemplates", false, false) {
        match &templates {
            None => println!("None"),
            Some(list) => {
                let (dirs, files): (Vec<_>, Vec<_>) = list.iter().partition(|t| std::fs::metadata(t).is_ok_and(|m| m.is_dir()));
                for d in dirs {
                    println!("not a file: {d}");
                }
                for f in files {
                    println!("{f}");
                }
            }
        }
        return 0;
    }
    // `config.validate(allow_stdin=True)`
    let raw_templates = if !alt_or_pos(&cfg).is_empty() { alt_or_pos(&cfg) } else { Vec::new() };
    let (deployment, params, param_files) = (cfg.list("deployment_files", false, false), cfg.list("parameters", false, false), cfg.list("parameter_files", false, false));
    let invalid = if !deployment.is_empty() && (!raw_templates.is_empty() || !params.is_empty() || !param_files.is_empty()) {
        Some("Deployment files cannot be used with templates, parameters, or parameter files")
    } else if !params.is_empty() && !param_files.is_empty() {
        Some("Cannot specify both --parameters and --parameter-files")
    } else if (!params.is_empty() || !param_files.is_empty()) && raw_templates.len() > 1 {
        Some("Parameters can only be used with a single template")
    } else {
        None
    };
    if let Some(e) = invalid {
        print!("Configuration error: {e}\n{HELP}");
        return 1;
    }
    let (mut dep_files, mut par_files) = (Vec::new(), Vec::new());
    for key in ["deployment_files", "parameter_files"] {
        let patterns = cfg.list(key, key == "parameter_files", true);
        if !patterns.is_empty() {
            let mut err = None;
            let found = glob_all(&patterns, true, bad_ok, &mut err);
            if let Some(e) = err {
                eprintln!("ValueError: {e}");
                return 1;
            }
            if key == "deployment_files" {
                dep_files = found;
                break;
            }
            par_files = found;
        }
    }
    let mut used: BTreeSet<&'static str> = BTreeSet::new();
    let mut all = Vec::new();
    let count;
    // `run_template_by_file_paths` decides once whether a template that cannot be read is reported
    let rc0 = cfg.rulecfg();
    let bad_ok = bad_ok || !rule_enabled("E0000", false, &Rulecfg { experimental: false, ignore: rc0.ignore.clone(), include: rc0.include.clone(), mandatory: rc0.mandatory.clone() });
    let file_match = |f: &str, (rule, message, s, e): (&'static str, String, Pos, Pos)| Match { file: Some(f.to_string()), rule: rule.into(), message, start: (s.line, s.col), end: (e.line, e.col), path: None, parent: None };
    if !dep_files.is_empty() {
        // one run per template, with the values of every deployment file that names it
        let mut order: Vec<(String, Vec<rules_params::PSet>)> = Vec::new();
        for f in &dep_files {
            match rules_params::parse_deployment_file(f) {
                Err(ms) => all.extend(ms.into_iter().map(|m| file_match(f, m))),
                Ok((tp, set)) => {
                    let key = template_key(&tp);
                    match order.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, v)) => v.push(set),
                        None => order.push((key, vec![set])),
                    }
                }
            }
        }
        let mut n = 0;
        for (path, sets) in order {
            let mut err = None;
            let found = glob_all(&[path], true, bad_ok, &mut err);
            if let Some(e) = err {
                eprintln!("ValueError: {e}"); // cfn-lint dies with a traceback and prints nothing
                return 1;
            }
            n += found.len();
            rules_params::set(sets);
            if lint_list(&found, &cfg, bad_ok, &mut all, &mut used) {
                return stop_code();
            }
        }
        return emit(&cfg, all, n, &used);
    }
    match templates {
        Some(list) => {
            count = list.len();
            if !par_files.is_empty() {
                let mut sets = Vec::new();
                for f in &par_files {
                    match rules_params::parse_parameter_file(f) {
                        Err(ms) => all.extend(ms.into_iter().map(|m| file_match(f, m))),
                        Ok(set) => sets.extend(set),
                    }
                }
                if !sets.is_empty() {
                    rules_params::set(sets);
                    if lint_list(&list, &cfg, bad_ok, &mut all, &mut used) {
                        return stop_code();
                    }
                }
            }
            rules_params::set(cfg.args.param_groups.iter().map(|g| rules_params::cli_set(g)).collect());
            if lint_list(&list, &cfg, bad_ok, &mut all, &mut used) {
                return stop_code();
            }
        }
        None => {
            if std::io::stdin().is_terminal() {
                about();
                print!("{HELP}");
                return 1;
            }
            count = 1;
            let mut bytes = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut bytes);
            all.extend(lint_text(None, &bytes, &cfg, false, &mut used));
            if cfg.abort.get() {
                crate::osmode::fatal(cfg.fatal.get());
                return stop_code();
            }
        }
    }
    let code = emit(&cfg, all, count, &used);
    if crate::osmode::skipped(false) { code | 32 } else { code }
}

/// The exit code of a run that stopped early: 1 when cfn-lint died with a Python error, 32 for an unknown region.
fn stop_code() -> i32 {
    if crate::osmode::fatal(false) { 1 } else { 32 }
}

/// Lints each file; true when a region cfn-lint does not know stopped the whole run.
/// One template file: its matches, the rules it used, and whether it asks the run to stop (`abort`).
/// Findings, rules used, whether the file stopped the run (and whether cfn-lint dies on it), log lines.
type Linted = (Vec<Match>, BTreeSet<&'static str>, (bool, bool), String);

fn lint_one(f: &str, cfg: &Config, bad_ok: bool) -> Linted {
    let name = Some(f.to_string());
    let mut used = BTreeSet::new();
    if std::fs::metadata(fs_path(f).as_ref()).is_ok_and(|m| m.is_dir()) {
        // Windows opens a directory with PermissionError, which cfn-lint words its own way (PC 09/12, `g/**`)
        let message = if crate::osmode::windows() { format!("Permission denied when accessing template file: {f}") } else { format!("Template references a directory, not a file: {f}") };
        let m = Match { file: name, rule: "E0000".into(), message, start: (1, 1), end: (1, 2), path: None, parent: None };
        return (if bad_ok || bad_ignored(cfg) { Vec::new() } else { vec![m] }, used, (false, false), String::new());
    }
    let bytes = std::fs::read(fs_path(f).as_ref()).unwrap_or_default();
    let ok = bad_ok || bad_ignored(cfg);
    let found = lint_text(name, &bytes, cfg, ok, &mut used);
    let log = cfg.logbuf.borrow_mut().as_mut().map(std::mem::take).unwrap_or_default();
    (found, used, (cfg.abort.get(), cfg.fatal.get()), log)
}

/// Worker threads for a list of templates: `CFNRS_JOBS` if set, else every core (cfn-lint itself uses one).
fn jobs(n: usize) -> usize {
    let want = std::env::var("CFNRS_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |c| c.get()));
    want.clamp(1, n.max(1))
}

/// Lints every file of `list` in order; true when one asked to stop (later files are then not reported, as in cfn-lint).
/// Files are independent, so they run on all cores; results are merged in the original order, so the output is the
/// same byte for byte as a one-thread run.
fn lint_list(list: &[String], cfg: &Config, bad_ok: bool, all: &mut Vec<Match>, used: &mut BTreeSet<&'static str>) -> bool {
    let n = jobs(list.len());
    let results: Vec<Linted> = if n <= 1 {
        let mut out = Vec::new();
        for f in list {
            let r = lint_one(f, cfg, bad_ok);
            let stop = r.2.0;
            out.push(r);
            if stop {
                break;
            }
        }
        out
    } else {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let stop_at = std::sync::atomic::AtomicUsize::new(usize::MAX);
        let sets = crate::rules_params::get();
        let slots: Vec<std::sync::Mutex<Option<Linted>>> = list.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..n {
                let (next, stop_at, slots, sets) = (&next, &stop_at, &slots, sets.clone());
                let mine = cfg.fork();
                // the schema walk recurses deeply on nested templates: give workers the main thread's 8 MB stack
                std::thread::Builder::new()
                    .stack_size(8 << 20)
                    .spawn_scoped(s, move || {
                        crate::rules_params::set(sets);
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= list.len() || i > stop_at.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            let r = lint_one(&list[i], &mine, bad_ok);
                            if r.2.0 {
                                stop_at.fetch_min(i, std::sync::atomic::Ordering::Relaxed);
                            }
                            if let Ok(mut slot) = slots[i].lock() {
                                *slot = Some(r);
                            }
                        }
                    })
                    .expect("spawn a lint worker");
            }
        });
        let mut out = Vec::new();
        for slot in slots {
            let Some(r) = slot.into_inner().ok().flatten() else { break };
            let stop = r.2.0;
            out.push(r);
            if stop {
                break;
            }
        }
        out
    };
    let mut stopped = false;
    for (found, u, (stop, fatal), log) in results {
        eprint!("{log}");
        all.extend(found);
        used.extend(u);
        if stop {
            crate::osmode::fatal(fatal);
            stopped = true;
            cfg.abort.set(true);
            break;
        }
    }
    stopped
}

/// `Path(template_file_path).resolve().relative_to(Path.cwd())`, or the path as given when it lies elsewhere.
fn template_key(tp: &str) -> String {
    let raw = norm(tp);
    let Ok(cwd) = std::env::current_dir() else { return raw };
    let full = if raw.starts_with('/') { std::path::PathBuf::from(&raw) } else { cwd.join(&raw) };
    let resolved = std::fs::canonicalize(&full).unwrap_or_else(|_| {
        let mut p = std::path::PathBuf::new();
        for c in full.components() {
            match c {
                std::path::Component::ParentDir => {
                    p.pop();
                }
                c => p.push(c),
            }
        }
        p
    });
    match resolved.strip_prefix(&cwd) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.to_string_lossy().into_owned(),
        Err(_) => raw,
    }
}

/// The templates `validate` sees: `-t`, else the positional ones (never the configuration file).
fn alt_or_pos(cfg: &Config) -> Vec<String> {
    let alt = cfg.list("template_alt", false, false);
    if alt.is_empty() { cfg.list("templates", false, false) } else { alt }
}

/// `any("E0000".startswith(x) for x in config.ignore_checks)`.
fn bad_ignored(cfg: &Config) -> bool {
    cfg.list("ignore_checks", true, true).iter().any(|x| "E0000".starts_with(x.as_str()))
}

fn glob_all(patterns: &[String], raise: bool, bad_ok: bool, err: &mut Option<String>) -> Vec<String> {
    let mut all = Vec::new();
    for p in patterns {
        let found = glob(p);
        if found.is_empty() && !bad_ok && raise && err.is_none() {
            *err = Some(format!("{p} could not be processed by glob.glob"));
        }
        all.extend(found);
    }
    let mut v: Vec<String> = all.iter().map(|p| if crate::osmode::windows() { norm_win(p) } else { norm(p) }).collect();
    v.sort();
    v
}
