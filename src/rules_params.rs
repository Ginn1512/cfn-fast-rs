//! Parameter files, deployment files and `--parameters`: E2900 (the values against the template's `Parameters`), E0100 (a
//! deployment file that is not a git-sync file) and E0200 (a parameter file that is not a list of
//! `ParameterKey`/`ParameterValue`). Ports `rules/parameter_files`, `rules/deployment_files` and the two runners.
//!
//! Limits: a value from `--parameters` or a file is only checked by E2900; cfn-lint also resolves `Ref`s to these values
//! in every other rule, which cfnrs does not do yet (those rules keep resolving to the parameter's default).
use crate::load::{Kind, Node, Pos};
use crate::rules::Finding;
use crate::schema::{Ctx, Hooks, Inst, Json, Py, Seg, VError, Validator, key_position, location, py};
use std::cell::RefCell;

/// cfn-lint's `ParameterSet`: where the values came from (a file name, `None` for the command line) and the values.
#[derive(Clone)]
pub struct PSet {
    pub source: Option<String>,
    pub params: Node,
}

thread_local! {
    static SETS: RefCell<Vec<PSet>> = const { RefCell::new(Vec::new()) };
}

/// The sets the next templates are linted with (`config.parameters`).
pub fn set(v: Vec<PSet>) {
    SETS.with(|s| *s.borrow_mut() = v);
}

/// The sets in force on this thread (copied into each worker thread of `cli::lint_list`).
pub fn get() -> Vec<PSet> {
    SETS.with(|s| s.borrow().clone())
}

fn pos(col: usize) -> Pos {
    Pos { line: 1, col }
}

fn scalar(s: &str, at: Pos) -> Node {
    Node { kind: Kind::Scalar { value: s.to_string(), plain: false }, start: at, end: at }
}

/// One `--parameters A=b C=d`: plain strings, so their keys carry no position (key and value share a span).
pub fn cli_set(items: &[String]) -> PSet {
    let mut entries: Vec<(Node, Node)> = Vec::new();
    for item in items {
        let (k, v) = item.split_once('=').unwrap_or((item, ""));
        let (k, v) = (k.trim(), v.trim());
        match entries.iter_mut().find(|(ek, _)| ek.as_str() == Some(k)) {
            Some(e) => e.1 = scalar(v, pos(1)),
            None => entries.push((scalar(k, pos(1)), scalar(v, pos(1)))),
        }
    }
    PSet { source: None, params: Node { kind: Kind::Map(entries), start: pos(1), end: pos(2) } }
}

/// What a file turned into: its values, or the matches to print (rule, message, start, end) in its place.
pub type Parsed<T> = Result<T, Vec<(&'static str, String, Pos, Pos)>>;

fn decode(text: &[u8]) -> Parsed<Node> {
    let empty = Node { kind: Kind::Map(Vec::new()), start: pos(1), end: pos(1) };
    let Ok(text) = std::str::from_utf8(text) else {
        return Err(vec![("E0000", "Cannot read file contents: {filename}".to_string(), pos(1), pos(2))]);
    };
    match crate::load::load_root(text) {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Ok(empty),
        Err(problems) => Err(problems.into_iter().map(|p| ("E0000", p.message, p.start, p.end)).collect()),
    }
}

/// `_parse_parameter_file`. `None` inside Ok: cfn-lint dies on this file (a number), cfnrs skips it.
pub fn parse_parameter_file(name: &str) -> Parsed<Option<PSet>> {
    let unsupported = || Err(vec![("E0200", format!("Parameter file {} is not supported", crate::load::py_repr(name)), pos(1), pos(1))]);
    let node = decode(&std::fs::read(name).unwrap_or_default())?;
    let mut entries: Vec<(Node, Node)> = Vec::new();
    match &node.kind {
        Kind::Seq(items) => {
            for item in items {
                let (Some((_, k)), Some((_, v))) = (item.entry("ParameterKey"), item.entry("ParameterValue")) else { return unsupported() };
                if !matches!(py(k), Py::Str(_) | Py::Int(_) | Py::Bool(_) | Py::Float(_)) {
                    return unsupported();
                }
                match entries.iter_mut().find(|(ek, _)| crate::schema::py_eq(&py(ek), &py(k))) {
                    Some(e) => e.1 = v.clone(),
                    None => entries.push((k.clone(), v.clone())),
                }
            }
        }
        Kind::Map(m) if !m.is_empty() => return unsupported(),
        Kind::Map(_) => {}
        Kind::Scalar { .. } => return Ok(None),
    }
    Ok(Some(PSet { source: Some(name.to_string()), params: Node { kind: Kind::Map(entries), ..node } }))
}

fn is_a(n: &Node, types: &[&str]) -> bool {
    let t = match py(n) {
        Py::Str(_) => &["string"][..],
        Py::Bool(_) => &["boolean"],
        Py::Int(_) | Py::BigInt(_) => &["integer", "number"],
        Py::Float(_) => &["number"],
        Py::List(_) => &["array"],
        Py::Dict(_) => &["object"],
        _ => &[],
    };
    t.iter().any(|x| types.contains(x))
}

/// `create_deployment_from_git_sync`: the template path and the values, or `None` when the file does not fit the schema.
fn git_sync(node: &Node) -> Option<(String, PSet)> {
    if !node.is_map() {
        return None;
    }
    let mut out: (Option<String>, Node) = (None, Node { kind: Kind::Map(Vec::new()), start: node.start, end: node.start });
    for (k, v) in node.entries() {
        match (k.as_str().filter(|_| matches!(py(k), Py::Str(_))), v) {
            (Some("template-file-path"), v) => {
                out.0 = Some(v.as_str().filter(|_| matches!(py(v), Py::Str(_)))?.to_string());
            }
            (Some("parameters"), v) => {
                if !v.is_map() || v.entries().iter().any(|(k, v)| !py_empty_key(k) && !is_a(v, &["array", "boolean", "integer", "number", "string"])) {
                    return None;
                }
                out.1 = v.clone();
            }
            (Some("tags"), v) => {
                if !v.is_map() || v.entries().iter().any(|(k, v)| !py_empty_key(k) && !is_a(v, &["string"])) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((out.0?, PSet { source: None, params: out.1 }))
}

fn py_empty_key(k: &Node) -> bool {
    matches!(py(k), Py::Str(s) if s.is_empty())
}

/// `_parse_deployment_file`.
pub fn parse_deployment_file(name: &str) -> Parsed<(String, PSet)> {
    let node = decode(&std::fs::read(name).unwrap_or_default())?;
    match git_sync(&node) {
        Some((path, mut set)) => {
            set.source = Some(name.to_string());
            Ok((path, set))
        }
        None => Err(vec![("E0100", format!("Deployment file {} is not supported", crate::load::py_repr(name)), pos(1), pos(1))]),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// E2900
// ---------------------------------------------------------------------------------------------------------------------

struct NoHooks;

impl Hooks for NoHooks {
    fn cfn_lint<'t>(&self, _: &str, _: Inst<'t>, _: &Ctx<'t>) -> Vec<VError<'t>> {
        Vec::new()
    }
}

fn key_name(k: &Node) -> String {
    match py(k) {
        Py::Str(s) => s.into_owned(),
        other => other.str(),
    }
}

fn json(n: &Node) -> Json {
    match &n.kind {
        Kind::Seq(s) => Json::Arr(s.iter().map(json).collect()),
        Kind::Map(m) => Json::Obj(m.iter().map(|(k, v)| (key_name(k), json(v))).collect()),
        Kind::Scalar { .. } => match py(n) {
            Py::None => Json::Null,
            Py::Bool(b) => Json::Bool(b),
            Py::Int(i) => Json::Int(i as i64),
            Py::Float(f) => Json::Float(f),
            Py::Str(s) => Json::Str(s.into_owned()),
            other => Json::Str(other.str()),
        },
    }
}

/// `Parameters._build_schema`. `None` when a constraint is not something the regex or enum keyword can take.
fn build_schema(parameters: &Node) -> Option<Json> {
    let (mut props, mut required) = (Vec::new(), Vec::new());
    let singular = || Json::Arr(["string", "integer", "number", "boolean"].iter().map(|s| Json::Str(s.to_string())).collect());
    for (k, v) in parameters.entries() {
        let name = key_name(k);
        let mut prop = Json::Obj(Vec::new());
        if v.is_map() {
            if v.entry("Default").is_none() {
                required.push(Json::Str(name.clone()));
            }
            if let Some(ty) = v.get("Type").filter(|t| matches!(py(t), Py::Str(_))) {
                let mut constraints = Vec::new();
                if let Some(a) = v.get("AllowedValues") {
                    if !a.is_seq() {
                        return None;
                    }
                    constraints.push(("enum".to_string(), json(a)));
                }
                if let Some(p) = v.get("Pattern") {
                    if !matches!(py(p), Py::Str(_)) {
                        return None;
                    }
                    constraints.push(("pattern".to_string(), json(p)));
                }
                prop = if ty.as_str().is_some_and(|t| t.contains("List")) {
                    let mut items = vec![("type".to_string(), singular())];
                    items.extend(constraints);
                    Json::Obj(vec![("type".to_string(), Json::Str("array".into())), ("items".to_string(), Json::Obj(items))])
                } else {
                    let mut e = vec![("type".to_string(), singular())];
                    e.extend(constraints);
                    Json::Obj(e)
                };
            }
        }
        props.push((name, prop));
    }
    Some(Json::Obj(vec![
        ("properties".into(), Json::Obj(props)),
        ("additionalProperties".into(), Json::Bool(false)),
        ("required".into(), Json::Arr(required)),
        ("type".into(), Json::Str("object".into())),
    ]))
}

/// E2900 for the template's `Parameters` against every set: each finding with the file its values came from.
pub fn e2900(template: &Node) -> Vec<(Finding, Option<String>)> {
    let sets = SETS.with(|s| s.borrow().clone());
    let mut out: Vec<(Finding, Option<String>)> = Vec::new();
    let Some(entry) = template.entry("Parameters") else { return out };
    let empty = Node { kind: Kind::Map(Vec::new()), start: entry.1.start, end: entry.1.end };
    let Some(schema) = build_schema(if entry.1.is_map() { &entry.1 } else { &empty }) else { return out };
    let mut ctx = Ctx::template();
    ctx.strict_types = false;
    ctx.add_cfn_lint_keyword = false;
    for set in &sets {
        let v = Validator::new(&schema, &NoHooks);
        for e in v.iter_errors(Inst::of(&set.params), &schema, &ctx) {
            if e.unknown {
                continue;
            }
            let mut full: Vec<Seg> = vec![Seg::Key(entry)];
            full.extend(e.path.iter().copied());
            let own = match e.path.back() {
                Some(Seg::Key(en)) => key_position(en),
                _ => None,
            };
            let (start, end) = own.or_else(|| location(template, &full)).unwrap_or((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 }));
            let path = full
                .iter()
                .map(|s| match s {
                    Seg::Key((k, _)) => crate::rules::seg_of(&py(k)),
                    Seg::Index(i) => crate::rules::seg_of(&Py::Int(*i as i128)),
                })
                .collect();
            let f = Finding { path: Some(path), parent: None, rule: "E2900", message: e.message.clone(), start, end };
            let dup = out.iter().any(|(g, s)| s == &set.source && g.message == f.message && g.start == f.start && g.end == f.end);
            if !dup {
                out.push((f, set.source.clone()));
            }
        }
    }
    out
}
