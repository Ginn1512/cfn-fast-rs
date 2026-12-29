//! Rules that need the name of the file being linted, or that read other files: E3043 (parameters of a nested stack).
//!
//! The original reads the nested template with `decode`; a rule that raises is reported by cfn-lint as E0002 and loses
//! all of its matches, here it says nothing (`None` from a rule function).
use crate::graph::sval;
use crate::load::{Kind, Node, Pos, py_str};
use crate::rules::Finding;
use crate::schema::{Ctx, Py, Seg, key_position, py};
use std::cell::RefCell;

/// Proven on every yardstick (see LEDGER.md).
pub const PROVEN: &[&str] = &["E3043", "E0002"];
/// Ported, reported only with `CFNRS_UNPROVEN`.
/// E0002 as E3043 raises it (the other rules' raises are not ported).
pub const UNPROVEN: &[&str] = &[];

fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

thread_local! {
    static FILE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// A path as this system writes it, with `/` between parts: on Windows `C:\x\t.yaml` becomes `C:/x/t.yaml`
/// (Windows opens either form).
fn slashes(p: &str) -> String {
    if cfg!(windows) { p.replace('\\', "/") } else { p.to_string() }
}

/// Absolute: `/...`, or on Windows a drive (`C:/...`).
fn is_abs(p: &str) -> bool {
    p.starts_with('/') || (cfg!(windows) && p.as_bytes().get(1) == Some(&b':'))
}

/// Python's `os.path.normpath` on a POSIX path.
fn normpath(p: &str) -> String {
    let abs = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for s in p.split('/') {
        match s {
            "" | "." => {}
            ".." if parts.last().is_some_and(|l| *l != "..") => {
                parts.pop();
            }
            ".." if abs => {}
            _ => parts.push(s),
        }
    }
    let body = parts.join("/");
    match (abs, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".to_string(),
        _ => body,
    }
}

/// `re.match(REGEX_DYN_REF, s)`: `^.*{{resolve:.+}}.*$`.
fn dyn_ref(s: &str) -> bool {
    !s.contains('\n') && s.find("{{resolve:").is_some_and(|i| s[i + 10..].char_indices().skip(1).any(|(j, _)| s[i + 10 + j..].starts_with("}}")))
}

/// Python's `str()` of a key.
fn key_text(n: &Node) -> String {
    sval(n).map(str::to_string).unwrap_or_else(|| py_str(n))
}

fn empty_map() -> Node {
    Node { kind: Kind::Map(Vec::new()), start: Pos::default(), end: Pos::default() }
}

/// The `Parameters` of the template stored in `path`, as `decode` plus `.get("Parameters", {})` give them: a file that
/// does not parse says nothing, an empty one has no parameters, a top-level scalar or list makes `.get` raise.
fn nested_parameters(path: &str) -> Result<Node, Option<String>> {
    let text = std::fs::read(path).map_err(|_| None)?;
    let text = std::str::from_utf8(&text).map_err(|_| None)?;
    let Some(t) = crate::load::load_root(text).map_err(|_| None)? else { return Ok(empty_map()) };
    if matches!(py(&t), Py::None) {
        return Ok(empty_map());
    }
    if !t.is_map() {
        return Err(Some(format!("'{}' object has no attribute 'get'", py_type(&t))));
    }
    Ok(t.get("Parameters").cloned().unwrap_or_else(empty_map))
}

/// cfn-lint's `get_value_from_scenario` for one value: `None` when it is dropped.
fn resolve<'t>(v: &'t Node, scenario: &dyn Fn(&str) -> Option<bool>) -> Result<Option<&'t Node>, String> {
    if let [(k, x)] = v.entries() {
        match sval(k) {
            Some("Fn::If") => {
                // `len(if_values)` (Linux lot 3022 lo/001575: `Fn::If: 99999999999`)
                if matches!(x.kind, Kind::Scalar { .. }) && !matches!(py(x), Py::Str(_)) {
                    return Err(format!("object of type '{}' has no len()", crate::rules_solo::type_name(x)));
                }
                if let [c, a, b] = x.items()
                    && let Some(chosen) = c.as_str().and_then(scenario)
                {
                    return resolve(if chosen { a } else { b }, scenario);
                }
            }
            Some("Ref") if x.as_str() == Some("AWS::NoValue") => return Ok(None),
            _ => {}
        }
    }
    Ok(Some(v))
}

/// Condition names of `get_conditions_from_property`, in order of appearance.
/// Indexes of the entries of `a` whose key is not a key of `b`, in the order Python iterates `set(a) - set(b)`: the
/// difference set is built by adding, in `set(a)`'s order, each key `b` lacks. Keys that are not all strings keep the
/// order they are written in.
fn diff_order(a: &[(Node, Node)], b: &[(Node, Node)]) -> Vec<usize> {
    let left: Vec<usize> = (0..a.len()).filter(|&i| !b.iter().any(|(n, _)| n.py_key() == a[i].0.py_key())).collect();
    let names: Option<Vec<&str>> = a.iter().map(|(k, _)| k.as_str()).collect();
    let Some(names) = names else { return left };
    let mut all = crate::pyhash::PySet::new();
    names.iter().for_each(|n| all.add(n));
    let mut diff = crate::pyhash::PySet::new();
    for n in all.iter() {
        if left.iter().any(|&i| names[i] == n) {
            diff.add(n);
        }
    }
    diff.iter().filter_map(|n| left.iter().copied().find(|&i| names[i] == n)).collect()
}

/// The condition name `n` as it is written in `v` (borrowed from the template, as the scenarios keep it).
fn find_name<'t>(v: &'t Node, n: &str) -> Option<&'t str> {
    let mut all = Vec::new();
    conditions(v, &mut all);
    all.into_iter().find(|x| *x == n)
}

fn conditions<'t>(v: &'t Node, out: &mut Vec<&'t str>) {
    match &v.kind {
        Kind::Map(m) => {
            if let [(k, x)] = m.as_slice()
                && let (Some("Fn::If"), [c, a, b]) = (sval(k), x.items())
                && let Some(name) = c.as_str()
            {
                if !out.contains(&name) {
                    out.push(name);
                }
                conditions(a, out);
                conditions(b, out);
            }
        }
        Kind::Seq(s) => s.iter().for_each(|i| conditions(i, out)),
        Kind::Scalar { .. } => {}
    }
}

/// `Err(None)`: not ported or silent; `Err(Some(message))`: the original raises with that message.
type Done = Result<(), Option<String>>;

/// The Python class cfn-lint's loader gives a value.
fn py_type(n: &Node) -> &'static str {
    match py(n) {
        Py::None => "NoneType",
        Py::Bool(_) => "bool",
        Py::Int(_) | Py::BigInt(_) => "int",
        Py::Float(_) => "float",
        Py::Str(_) | Py::Date(..) | Py::DateTime(_) => "str_node",
        Py::List(_) => "list_node",
        Py::Dict(_) => "dict_node",
    }
}

type Group<'t> = (Option<Vec<(&'t str, bool)>>, Option<&'t Node>, Option<&'t Node>);

/// E3043 for one resource; `None` when the original would raise or the scenarios are not ported.
fn stack(name: &Node, props: &Node, location_key: &str, base: &str, out: &mut Vec<Finding>) -> Done {
    let (loc_node, params_entry) = (props.get(location_key), props.entry("Parameters"));
    // `get_conditions_scenarios_from_object({location_key: ..., "Parameters": ...})`: the union of the two values'
    // condition sets, listed in Python's set order (`list(con)`, so `PYTHONHASHSEED` decides the order the conditions
    // are named in a message; corpus stacks.yaml)
    let mut con = crate::pyhash::PySet::new();
    for v in [loc_node, params_entry.map(|e| &e.1)].into_iter().flatten() {
        con = con.union(&crate::rules_e3019::property_conditions(v));
    }
    let names: Vec<&str> = con.iter().filter_map(|n| [loc_node, params_entry.map(|e| &e.1)].into_iter().flatten().find_map(|v| find_name(v, n))).collect();
    let mut groups: Vec<Group> = Vec::new();
    let fake = (name.clone(), empty_map());
    let ctx = Ctx { path: vec![Seg::Key(&fake), Seg::Key(&fake)], cfn_path: Vec::new(), functions: Vec::new(), strict_types: false, unresolvable: false, add_cfn_lint_keyword: false, validate_dynamic_references: false, swaps: 0, assumed: None };
    let masks = if names.is_empty() { Vec::new() } else { crate::rules_resources::scenarios(&names, &ctx).ok_or(None)? };
    if masks.is_empty() {
        let l = loc_node.map(|n| resolve(n, &|_| None)).transpose().map_err(Some)?.flatten();
        let p = params_entry.map(|e| resolve(&e.1, &|_| None)).transpose().map_err(Some)?.flatten();
        groups.push((None, l, p));
    }
    for bits in masks {
        let sc: Vec<(&str, bool)> = names.iter().enumerate().map(|(i, n)| (*n, bits >> i & 1 == 1)).collect();
        let look = |c: &str| sc.iter().find(|(n, _)| *n == c).map(|x| x.1);
        let l = loc_node.map(|n| resolve(n, &look)).transpose().map_err(Some)?.flatten();
        let p = params_entry.map(|e| resolve(&e.1, &look)).transpose().map_err(Some)?.flatten();
        // an empty resolved object is dropped
        if l.is_some() || p.is_some() {
            groups.push((Some(sc), l, p));
        }
    }
    let Some(params_entry) = params_entry else { return Ok(()) };
    let (params_key, resource) = (&params_entry.0, key_text(name));
    for (scenario, loc, params) in groups {
        let (Some(loc), Some(params)) = (loc.and_then(Node::as_str), params) else { continue };
        if loc.starts_with("http://") || loc.starts_with("https://") || loc.starts_with("s3://") {
            continue;
        }
        let loc = slashes(loc);
        let path = if is_abs(&loc) { normpath(&loc) } else { normpath(&format!("{base}/{loc}")) };
        if dyn_ref(&path) || !params.is_map() {
            continue;
        }
        let nested = match nested_parameters(&path) {
            Ok(n) if n.is_map() => n,
            Ok(_) | Err(None) => continue,
            Err(e) => return Err(e),
        };
        let text = scenario.as_ref().map(|s| s.iter().map(|(k, v)| format!("when condition \"{k}\" is {}", if *v { "True" } else { "False" })).collect::<Vec<_>>().join(" and "));
        let at = format!("Resources/{resource}/Properties/Parameters");
        let (own, theirs) = (params.entries(), nested.entries());
        // `for key in set(a) - set(b)`: the order of the difference set (corpus sam_stacks.yaml)
        let own_order = diff_order(own, theirs);
        let own: Vec<&(Node, Node)> = own_order.iter().map(|&i| &own[i]).collect();
        let their_order = diff_order(theirs, params.entries());
        let theirs: Vec<&(Node, Node)> = their_order.iter().map(|&i| &theirs[i]).collect();
        for entry in own {
            let k = &entry.0;
            {
                let (msg, node) = match &text {
                    None => (format!("Specified parameter \"{}\" doesn't exist in nested stack template at {at}/{}", key_text(k), key_text(k)), key_position(entry).unwrap_or((params_key.start, params_key.end))),
                    Some(t) => (format!("Specified parameter \"{}\" doesn't exist in nested stack template {t}", key_text(k)), (params_key.start, params_key.end)),
                };
                let mut path: Vec<crate::rules::PathSeg> = vec!["Resources".into(), resource.to_string().as_str().into(), "Properties".into(), "Parameters".into()];
                if text.is_none() {
                    path.push(crate::rules::seg_key(k));
                }
                out.push(Finding { path: Some(path), parent: None, rule: "E3043", message: msg, start: node.0, end: node.1 });
            }
        }
        for (k, v) in theirs {
            {
                // `.get("Default")` on a parameter that is not a mapping raises
                if !v.is_map() {
                    return Err(Some(format!("'{}' object has no attribute 'get'", py_type(v))));
                }
                if v.get("Default").is_none_or(|d| matches!(&d.kind, Kind::Scalar { value, plain: true } if matches!(value.as_str(), "null" | "Null" | "NULL" | "~" | ""))) {
                    let msg = match &text {
                        None => format!("Nested stack template parameter \"{}\" is not specified at {at}", key_text(k)),
                        Some(t) => format!("Nested stack template parameter \"{}\" is not specified {t}", key_text(k)),
                    };
                    out.push(Finding { path: Some(vec!["Resources".into(), resource.to_string().as_str().into(), "Properties".into(), "Parameters".into()]), parent: None, rule: "E3043", message: msg, start: params_key.start, end: params_key.end });
                }
            }
        }
    }
    Ok(())
}

fn e3043(t: &Node, out: &mut Vec<Finding>) -> Done {
    let file = slashes(&FILE.with(|f| f.borrow().clone()).ok_or(None)?);
    let cwd = slashes(&std::env::current_dir().ok().ok_or(None)?.to_string_lossy());
    let abs = if is_abs(&file) { normpath(&file) } else { normpath(&format!("{cwd}/{file}")) };
    let base = abs.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d }).to_string();
    for (ty, key) in [("AWS::CloudFormation::Stack", "TemplateURL"), ("AWS::Serverless::Application", "Location")] {
        for (name, res) in t.get("Resources").ok_or(None)?.entries() {
            if res.get("Type").and_then(Node::as_str) != Some(ty) {
                continue;
            }
            match res.entry("Properties") {
                None => {}
                Some((_, p)) if p.is_map() => stack(name, p, key, &base, out)?,
                Some((_, p)) => return Err(Some(format!("'{}' object has no attribute 'get'", py_type(p)))),
            }
        }
    }
    Ok(())
}

/// `Ref: AWS::Region` and `AWS::Partition` are plain atoms for the scenarios built without a region; the solver of
/// `rules_resources` does not take them (it pins the region for the schema rules), so they are renamed to two
/// references it does take before it reads the conditions.
fn plain_refs(n: &Node) -> Node {
    let kind = match &n.kind {
        Kind::Scalar { value, plain } => Kind::Scalar { value: match value.as_str() { "AWS::Region" => "AWS::NotificationARNs".into(), "AWS::Partition" => "AWS::NoValue".into(), v => v.into() }, plain: *plain },
        Kind::Seq(s) => Kind::Seq(s.iter().map(plain_refs).collect()),
        Kind::Map(m) => Kind::Map(m.iter().map(|(k, v)| (k.clone(), plain_refs(v))).collect()),
    };
    Node { kind, start: n.start, end: n.end }
}

pub fn run(file: Option<&str>, t: &Node, out: &mut Vec<Finding>) {
    FILE.with(|f| *f.borrow_mut() = file.map(str::to_string));
    let mut found = Vec::new();
    if reported("E3043") && t.get("Resources").is_some_and(Node::is_map) {
        let rewritten = t.entry("Conditions").map(|(k, c)| {
            let mut e = t.clone();
            if let Kind::Map(m) = &mut e.kind {
                m.iter_mut().filter(|(x, _)| x.start == k.start).for_each(|(_, v)| *v = plain_refs(c));
            }
            e
        });
        if let Some(e) = &rewritten {
            crate::rules_resources::prepare(e);
        }
        match e3043(t, &mut found) {
            Ok(()) => {}
            Err(raised) => {
                found.clear();
                if let (Some(ty), true) = (raised, reported("E0002")) {
                    let message = format!("Unknown exception while processing rule E3043: {}", crate::load::py_repr(&ty));
                    found.push(Finding { path: None, parent: None, rule: "E0002", message, start: Pos { line: 1, col: 1 }, end: Pos { line: 1, col: 2 } });
                }
            }
        }
        if rewritten.is_some() {
            crate::rules_resources::prepare(t);
        }
        for f in found {
            if !out.iter().any(|o| o.rule == f.rule && o.message == f.message && o.start == f.start && o.end == f.end) {
                out.push(f);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same files (probes in snip18/p).
    use super::*;

    fn lint(nested: &str, template: &str) -> Vec<String> {
        // one directory per call (tests run side by side)
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cfnrs-nested-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // removed when the call ends, a failed assertion or panic included
        struct Gone(std::path::PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _gone = Gone(dir.clone());
        std::fs::write(dir.join("n.yaml"), nested).unwrap();
        let t = crate::load::load(template).ok().flatten().unwrap();
        let mut out = Vec::new();
        // the rule is off by default; the probe runs it directly
        FILE.with(|f| *f.borrow_mut() = Some(dir.join("t.yaml").to_string_lossy().into_owned()));
        if let Err(raised) = e3043(&t, &mut out) {
            out.clear();
            out.extend(raised.map(|ty| Finding { path: None, parent: None, rule: "E0002", message: format!("Unknown exception while processing rule E3043: {}", crate::load::py_repr(&ty)), start: Pos { line: 1, col: 1 }, end: Pos { line: 1, col: 2 } }));
        }
        let mut v: Vec<String> = out.iter().map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.col, f.rule, f.message)).collect();
        v.sort();
        v
    }

    const STACK: &str = "Resources:\n  S1:\n    Type: AWS::CloudFormation::Stack\n    Properties:\n      TemplateURL: ./x/../n.yaml\n      Parameters:\n        B: 1\n        Z: 2\n";

    #[test]
    fn missing_and_unknown_parameters() {
        let n = "Parameters:\n  A:\n    Type: String\n  B:\n    Type: String\n    Default: x\n  C:\n    Type: String\n    Default: null\n";
        assert_eq!(
            lint(n, STACK),
            [
                "6:7:17:E3043:Nested stack template parameter \"A\" is not specified at Resources/S1/Properties/Parameters",
                "6:7:17:E3043:Nested stack template parameter \"C\" is not specified at Resources/S1/Properties/Parameters",
                "8:9:10:E3043:Specified parameter \"Z\" doesn't exist in nested stack template at Resources/S1/Properties/Parameters/Z",
            ]
        );
    }

    #[test]
    fn nested_template_that_is_not_a_mapping_raises() {
        assert_eq!(lint("abc", STACK), ["1:1:2:E0002:Unknown exception while processing rule E3043: \"'str_node' object has no attribute 'get'\""]);
        assert_eq!(lint("[1, 2]", STACK), ["1:1:2:E0002:Unknown exception while processing rule E3043: \"'list_node' object has no attribute 'get'\""]);
        assert_eq!(lint("Parameters:\n  A: abc\n", STACK), ["1:1:2:E0002:Unknown exception while processing rule E3043: \"'str_node' object has no attribute 'get'\""]);
        // an empty file has no parameters
        assert_eq!(lint("", STACK).len(), 2);
    }

    #[test]
    fn paths_and_references() {
        assert_eq!(normpath("/a/b/../c/./d"), "/a/c/d");
        assert_eq!(normpath("/../a"), "/a");
        assert!(dyn_ref("/a/{{resolve:ssm:x}}/b"));
        assert!(!dyn_ref("/a/{{resolve:}}/b"));
    }
}
