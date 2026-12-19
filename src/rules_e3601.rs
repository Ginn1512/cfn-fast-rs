//! E3601 (`StateMachineDefinition`): a Step Functions definition, written as a mapping (`Definition`) or as a JSON
//! string (`DefinitionString`), against the states-language schema. The two schemas are cfn-lint's own objects after
//! its constructor ran (`rule.schema`, `rule.jsonata_schema`), dumped once with the installed 1.61.0 and packed raw
//! LZMA (data/e3601.lzma, 2 KB for 39 KB of JSON), so the JSONata rewrite is the original's, not a re-telling of it.

use crate::load::{Kind, Node, Pos};
use crate::schema::{is_function, py, Ctx, Inst, Json, Py, Seg, VError, Validator};
use std::collections::VecDeque;
use std::sync::OnceLock;

pub const PROVEN: [&str; 1] = ["E3601"];
pub const UNPROVEN: [&str; 0] = [];
const ID: &str = "E3601";
const KEYWORD: &str = "Resources/AWS::StepFunctions::StateMachine/Properties";

pub fn reported(rule: &str) -> Option<&'static str> {
    (rule == ID && (PROVEN.contains(&ID) || crate::rules::unproven())).then_some(ID)
}

/// `(rule.schema, rule.jsonata_schema)`.
fn schemas() -> &'static (Json, Json) {
    static S: OnceLock<(Json, Json)> = OnceLock::new();
    S.get_or_init(|| {
        let raw = crate::lzma::decode_raw(include_bytes!("../data/e3601.lzma"), 38976).expect("embedded E3601 schema");
        let all = crate::schema::parse_json(std::str::from_utf8(&raw).expect("embedded E3601 schema")).expect("embedded E3601 schema");
        let Json::Obj(mut parts) = all else { panic!("embedded E3601 schema") };
        let jsonata = parts.pop().expect("embedded E3601 schema").1;
        let base = parts.pop().expect("embedded E3601 schema").1;
        (base, jsonata)
    })
}

fn entry<'t>(n: &'t Node, key: &str) -> Option<&'t (Node, Node)> {
    n.entries().iter().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key))
}

fn falsy(n: &Node) -> bool {
    match &n.kind {
        Kind::Map(m) => m.is_empty(),
        Kind::Seq(s) => s.is_empty(),
        Kind::Scalar { .. } => match py(n) {
            Py::None => true,
            Py::Bool(b) => !b,
            Py::Int(i) => i == 0,
            Py::Float(f) => f == 0.0,
            Py::Str(s) => s.is_empty(),
            _ => false,
        },
    }
}

/// The `cfnLint` keyword at a state machine's properties (`StateMachineDefinition.validate`).
pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if keyword != KEYWORD || reported(ID).is_none() || !inst.node.is_map() {
        return Vec::new();
    }
    let subs: Vec<String> = match entry(inst.node, "DefinitionSubstitutions") {
        Some((_, v)) if v.is_map() => v.entries().iter().filter_map(|(k, _)| match py(k) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect(),
        _ => Vec::new(),
    };
    let keys: &[&str] = if crate::rules_bulk2::serverless() { &["Definition"] } else { &["Definition", "DefinitionString"] };
    let mut out = Vec::new();
    for k in keys {
        let Some(ent) = entry(inst.node, k) else { continue };
        let value = inst.child(&ent.1);
        if is_function(&value).is_some() || falsy(&ent.1) {
            continue;
        }
        let as_string = match py(&ent.1) { Py::Str(s) => Some(s), _ => None };
        let (def, string_ctx): (&'t Node, Option<Ctx<'t>>) = match as_string {
            Some(text) => match loads(&text) {
                // the decoded definition lives as long as the run (small, never freed: no address is reused)
                Ok(doc) => (Box::leak(Box::new(doc)), Some(Ctx { functions: Vec::new(), ..ctx.clone() })),
                Err(()) => return out,
            },
            None => (&ent.1, None),
        };
        let (base, jsonata) = schemas();
        let chosen = match entry(def, "QueryLanguage").map(|e| &e.1) {
            None => base,
            Some(q) => match (is_function(&Inst::of(q)), py(q)) {
                (Some(("Ref", v)), _) if v.as_str() == Some("AWS::NoValue") => base,
                (Some(_), _) => continue,
                (None, Py::None) => base,
                (None, Py::Str(s)) if s == "JSONPath" => base,
                (None, Py::Str(s)) if s == "JSONata" => jsonata,
                _ => continue,
            },
        };
        let at = if string_ctx.is_some() { Inst::of(def) } else { value };
        let (schema, vctx) = match &string_ctx { Some(c) => (base, c), None => (chosen, ctx) };
        for mut e in Validator::new(chosen, &crate::rules_schema::Registry).iter_errors(at, schema, vctx) {
            if e.unknown {
                continue;
            }
            if let Py::Str(s) = crate::rules_bulk::err_instance(at, &e.path) {
                let name = s.replace("${", "").replace('}', "");
                if subs.iter().any(|x| x == name.trim()) {
                    continue;
                }
                // cfn-lint 1.64: a placeholder anywhere in the string is replaced before Step Functions reads it
                if placeholders(&s).iter().any(|p| subs.iter().any(|x| x == p.trim())) {
                    continue;
                }
            }
            if string_ctx.is_some() {
                fix_message(&mut e);
            }
            e.path.push_front(Seg::Key(ent));
            if e.keyword.as_deref() == Some("") {
                let last = match e.path.back() {
                    Some(Seg::Key((k, _))) => py(k).repr(),
                    Some(Seg::Index(i)) => i.to_string(),
                    None => String::new(),
                };
                e.message = format!("Additional properties are not allowed ({last} was unexpected)");
            }
            if !e.keyword.as_deref().is_some_and(|w| w.starts_with("fn_") || w == "cfnLint") {
                e.rule = Some(ID);
            }
            clean(&mut e);
            out.push(e);
        }
        // a definition (or a Parallel branch) that is no mapping: `.get` raises inside the `cfnLint` keyword, which
        // reports the exception (E1101) after the errors already yielded and stops there
        if let Err(n) = start_at(def, ent, None, &mut out) {
            let m = format!("'{}' object has no attribute 'get'", type_name(n, string_ctx.is_some()));
            let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&m)));
            e.keyword = Some("cfnLint".into());
            out.push(e);
            return out;
        }
    }
    out
}

/// Python's type name of a value: the template's own mappings, lists and strings are cfn-lint's `*_node` classes,
/// what `json.loads` decoded is plain.
fn type_name(n: &Node, decoded: bool) -> &'static str {
    match &n.kind {
        Kind::Map(_) => if decoded { "dict" } else { "dict_node" },
        Kind::Seq(_) => if decoded { "list" } else { "list_node" },
        Kind::Scalar { .. } => match py(n) {
            Py::None => "NoneType",
            Py::Bool(_) => "bool",
            Py::Int(_) | Py::BigInt(_) => "int",
            Py::Float(_) => "float",
            Py::Str(_) => if decoded { "str" } else { "str_node" },
            Py::Date(..) => "date",
            Py::DateTime(_) => "datetime",
            _ => "object",
        },
    }
}

/// `_fix_message`: an error below the top of a JSON-string definition names where it is.
fn fix_message(e: &mut VError) {
    if e.path.len() > 1 {
        let at: Vec<String> = e.path.iter().map(|s| match s { Seg::Key((k, _)) => py(k).str(), Seg::Index(i) => i.to_string() }).collect();
        e.message = format!("{} at {}", e.message, crate::load::py_repr(&at.join("/")));
    }
    for c in &mut e.context {
        fix_message(c);
    }
}

/// `_clean_error`.
fn clean(e: &mut VError) {
    if e.rule.is_none() && !e.keyword.as_deref().is_some_and(|w| w.starts_with("fn") || w == "ref") {
        e.rule = Some(ID);
    }
    for c in &mut e.context {
        clean(c);
    }
}

/// `_validate_start_at`: `StartAt` names a state of `States`, at the top and in every Parallel branch and Map
/// processor below. `Err`: the definition or branch that is no mapping, where cfn-lint raises.
fn start_at<'t>(def: &'t Node, k: &'t (Node, Node), path: Option<&[Seg<'t>]>, out: &mut Vec<VError<'t>>) -> Result<(), &'t Node> {
    if !def.is_map() {
        return Err(def);
    }
    let (Some(start), Some(states)) = (entry(def, "StartAt"), entry(def, "States")) else { return Ok(()) };
    let Py::Str(name) = py(&start.1) else { return Ok(()) };
    // cfn-lint 1.64 `_expand_states`: each branch of an `Fn::If` States (any other function: skipped)
    let mut dicts: Vec<&'t Node> = Vec::new();
    expand_states(&states.1, &mut dicts);
    if dicts.is_empty() {
        return Ok(());
    }
    if dicts.iter().any(|d| !d.entries().iter().any(|(s, _)| matches!(py(s), Py::Str(x) if x == name))) {
        let base = path.unwrap_or(&[]);
        let display = match path {
            None => "/StartAt".to_string(),
            Some(p) => {
                let parts: Vec<String> = p.iter().map(|s| match s { Seg::Key((k, _)) => py(k).str(), Seg::Index(i) => i.to_string() }).collect();
                format!("/{}/StartAt", parts.join("/"))
            }
        };
        let mut e = VError::new(format!("Missing 'Next' target '{name}' at {display}"));
        e.path = std::iter::once(Seg::Key(k)).chain(base.iter().copied()).chain([Seg::Key(start)]).collect::<VecDeque<_>>();
        e.rule = Some(ID);
        out.push(e);
    }
    let base: Vec<Seg<'t>> = path.map(<[Seg]>::to_vec).unwrap_or_default();
    for state in dicts.iter().flat_map(|d| d.entries()) {
        if !state.1.is_map() {
            continue;
        }
        let ty = entry(&state.1, "Type").map(|t| py(&t.1));
        if matches!(&ty, Some(Py::Str(t)) if t == "Parallel") {
            let Some(branches) = entry(&state.1, "Branches") else { continue };
            if !branches.1.is_seq() {
                continue;
            }
            for (i, branch) in branches.1.items().iter().enumerate() {
                let p: Vec<Seg<'t>> = base.iter().copied().chain([Seg::Key(states), Seg::Key(state), Seg::Key(branches), Seg::Index(i)]).collect();
                start_at(branch, k, Some(&p), out)?;
            }
        }
        if matches!(&ty, Some(Py::Str(t)) if t == "Map") {
            for key in ["ItemProcessor", "Iterator"] {
                if let Some(sub) = entry(&state.1, key).filter(|e| e.1.is_map()) {
                    let p: Vec<Seg<'t>> = base.iter().copied().chain([Seg::Key(states), Seg::Key(state), Seg::Key(sub)]).collect();
                    start_at(&sub.1, k, Some(&p), out)?;
                }
            }
        }
    }
    Ok(())
}

fn expand_states<'t>(n: &'t Node, out: &mut Vec<&'t Node>) {
    match crate::schema::is_function(&Inst::of(n)) {
        Some(("Fn::If", v)) => {
            if let [_, a, b] = v.items() {
                expand_states(a, out);
                expand_states(b, out);
            }
        }
        Some(_) => {}
        None if n.is_map() => out.push(n),
        None => {}
    }
}

/// `_PLACEHOLDER.findall` (`\$\{([^}]*)\}`).
fn placeholders(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = s[from..].find("${").map(|i| i + from) {
        match s[p + 2..].find('}') {
            Some(q) => {
                out.push(&s[p + 2..p + 2 + q]);
                from = p + 2 + q + 1;
            }
            None => break,
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// Python's `json.loads` (strict): what `DefinitionString` decodes to, or `Err` for a `JSONDecodeError`
// ---------------------------------------------------------------------------------------------------------------------

/// Every decoded node shares one position, so no key of it claims a place in the template (`key_position`): errors
/// fall back to the `DefinitionString` key, as cfn-lint's path lookup does.
const AT: Pos = Pos { line: 1, col: 1 };

fn node(kind: Kind) -> Node {
    Node { kind, start: AT, end: AT }
}

fn plain(value: String) -> Node {
    node(Kind::Scalar { value, plain: true })
}

pub(crate) fn loads(text: &str) -> Result<Node, ()> {
    let s = text.as_bytes();
    let mut i = ws(s, 0);
    let v = value(s, &mut i, 0)?;
    (ws(s, i) == s.len()).then_some(v).ok_or(())
}

fn ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn value(s: &[u8], i: &mut usize, depth: usize) -> Result<Node, ()> {
    if depth > 900 {
        return Err(());
    }
    let rest = &s[*i..];
    let word = |w: &str, n: Node, i: &mut usize| -> Result<Node, ()> {
        if rest.starts_with(w.as_bytes()) {
            *i += w.len();
            Ok(n)
        } else {
            Err(())
        }
    };
    match rest.first() {
        Some(b'"') => {
            *i += 1;
            Ok(node(Kind::Scalar { value: string(s, i)?, plain: false }))
        }
        Some(b'{') => {
            *i = ws(s, *i + 1);
            let mut m: Vec<(Node, Node)> = Vec::new();
            if s.get(*i) == Some(&b'}') {
                *i += 1;
                return Ok(node(Kind::Map(m)));
            }
            loop {
                if s.get(*i) != Some(&b'"') {
                    return Err(());
                }
                *i += 1;
                let key = string(s, i)?;
                *i = ws(s, *i);
                if s.get(*i) != Some(&b':') {
                    return Err(());
                }
                *i = ws(s, *i + 1);
                let v = value(s, i, depth + 1)?;
                // `dict(pairs)`: a repeated key keeps its first place and takes the last value
                match m.iter_mut().find(|(k, _)| matches!(&k.kind, Kind::Scalar { value, .. } if *value == key)) {
                    Some(slot) => slot.1 = v,
                    None => m.push((node(Kind::Scalar { value: key, plain: false }), v)),
                }
                *i = ws(s, *i);
                match s.get(*i) {
                    Some(b',') => *i = ws(s, *i + 1),
                    Some(b'}') => {
                        *i += 1;
                        return Ok(node(Kind::Map(m)));
                    }
                    _ => return Err(()),
                }
            }
        }
        Some(b'[') => {
            *i = ws(s, *i + 1);
            let mut l = Vec::new();
            if s.get(*i) == Some(&b']') {
                *i += 1;
                return Ok(node(Kind::Seq(l)));
            }
            loop {
                l.push(value(s, i, depth + 1)?);
                *i = ws(s, *i);
                match s.get(*i) {
                    Some(b',') => *i = ws(s, *i + 1),
                    Some(b']') => {
                        *i += 1;
                        return Ok(node(Kind::Seq(l)));
                    }
                    _ => return Err(()),
                }
            }
        }
        Some(b'n') => word("null", plain("null".into()), i),
        Some(b't') => word("true", plain("true".into()), i),
        Some(b'f') => word("false", plain("false".into()), i),
        Some(b'N') => word("NaN", plain(".nan".into()), i),
        Some(b'I') => word("Infinity", plain(".inf".into()), i),
        Some(b'-') if rest.starts_with(b"-Infinity") => word("-Infinity", plain("-.inf".into()), i),
        Some(b'-' | b'0'..=b'9') => number(s, i),
        _ => Err(()),
    }
}

/// `NUMBER_RE`: `(-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?`; an int stays digits, a float becomes the plain YAML 1.1
/// float of the same value (its mantissa always has a dot, so `1e+16` reads back as a float).
fn number(s: &[u8], i: &mut usize) -> Result<Node, ()> {
    let start = *i;
    let digits = |j: usize| (j..s.len()).find(|&x| !s[x].is_ascii_digit()).unwrap_or(s.len());
    let mut j = start + usize::from(s[start] == b'-');
    match s.get(j) {
        Some(b'0') => j += 1,
        Some(b'1'..=b'9') => j = digits(j),
        _ => return Err(()),
    }
    let mut float = false;
    if s.get(j) == Some(&b'.') && s.get(j + 1).is_some_and(u8::is_ascii_digit) {
        j = digits(j + 1);
        float = true;
    }
    if matches!(s.get(j), Some(b'e' | b'E')) {
        let k = j + 1 + usize::from(matches!(s.get(j + 1), Some(b'+' | b'-')));
        if s.get(k).is_some_and(u8::is_ascii_digit) {
            j = digits(k);
            float = true;
        }
    }
    let text = std::str::from_utf8(&s[start..j]).map_err(|_| ())?;
    *i = j;
    if !float {
        return Ok(plain(text.to_string()));
    }
    let f: f64 = text.parse().map_err(|_| ())?;
    let repr = if f.is_infinite() {
        if f > 0.0 { ".inf".to_string() } else { "-.inf".to_string() }
    } else {
        let r = crate::schema::py_float(f);
        match r.split_once('e') {
            Some((m, e)) if !m.contains('.') => format!("{m}.0e{e}"),
            _ => r,
        }
    };
    Ok(plain(repr))
}

/// `scanstring` (strict): the text after the opening quote, up to the closing one. A lone surrogate, which Python
/// keeps and Rust cannot hold, is an `Err` too (the rule stays silent).
fn string(s: &[u8], i: &mut usize) -> Result<String, ()> {
    let mut out = String::new();
    let hex = |at: usize| -> Result<u32, ()> {
        let h = s.get(at..at + 4).ok_or(())?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return Err(());
        }
        u32::from_str_radix(std::str::from_utf8(h).map_err(|_| ())?, 16).map_err(|_| ())
    };
    loop {
        let from = *i;
        while *i < s.len() && s[*i] != b'"' && s[*i] != b'\\' && s[*i] >= 0x20 {
            *i += 1;
        }
        out.push_str(std::str::from_utf8(&s[from..*i]).map_err(|_| ())?);
        match s.get(*i) {
            Some(b'"') => {
                *i += 1;
                return Ok(out);
            }
            Some(b'\\') => {
                let c = *s.get(*i + 1).ok_or(())?;
                *i += 2;
                let ch = match c {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let mut u = hex(*i)?;
                        *i += 4;
                        if (0xd800..0xdc00).contains(&u) && s.get(*i..*i + 2) == Some(b"\\u") {
                            let lo = hex(*i + 2)?;
                            if (0xdc00..0xe000).contains(&lo) {
                                u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                                *i += 6;
                            }
                        }
                        char::from_u32(u).ok_or(())?
                    }
                    _ => return Err(()),
                };
                out.push(ch);
            }
            _ => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repr(t: &str) -> Option<String> {
        loads(t).ok().map(|n| crate::schema::py(&n).repr())
    }

    #[test]
    fn loads_like_python_json() {
        assert_eq!(repr(r#" {"a": [1, 2.5, -0, 1e5, 1E-7, true, null, NaN, -Infinity], "a": "x\u00e9\ud83d\ude00"} "#).as_deref(), Some("{'a': 'xé😀'}"));
        assert_eq!(repr("[1e400, 0.1, 10]").as_deref(), Some("[inf, 0.1, 10]"));
        assert_eq!(repr("[1e5, 1.5e+20]").as_deref(), Some("[100000.0, 1.5e+20]"));
        for bad in ["", "[1,]", "{\"a\":1,}", "01", "1.", "\"a\tb\"", "\"\\x\"", "[1] x", "\u{feff}[]", "\"\\ud800\"", "{'a':1}", "tru", "-"] {
            assert!(loads(bad).is_err(), "{bad:?}");
        }
        assert!(loads("\"1.\"").is_ok());
    }
}
