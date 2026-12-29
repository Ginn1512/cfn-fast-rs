//! The `AWS::LanguageExtensions` transform, a port of cfn-lint's `template/transforms/_language_extensions.py`.
//!
//! cfn-lint expands `Fn::ForEach` (and resolves `Fn::FindInMap`, `Ref` and `Fn::Sub` that only depend on the loop
//! variables) before it runs a single rule. Keys that the expansion produces keep the position of the key they came
//! from, so a finding on an expanded name points at the original `Fn::ForEach` body. An expansion that cannot be done
//! is rule E0001. The port keeps the original's quirks: a `null` value is dropped from every mapping, `Fn::Sub` text
//! with no variable is replaced by the plain string, an unresolvable collection becomes two random names.
use crate::load::{Kind, Node, Pos, py_repr, py_str};
use std::collections::HashMap;

/// Python's `repr` of a loaded value (`str` of it inside a message).
fn repr(n: &Node) -> String {
    match &n.kind {
        Kind::Map(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", repr(k), repr(v))).collect::<Vec<_>>().join(", ")),
        Kind::Seq(s) => format!("[{}]", s.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Kind::Scalar { .. } => match n.pystr() {
            Some(text) => py_repr(text),
            None => py_str(n),
        },
    }
}

/// Strings as cfn-lint's loader (PyYAML) sees them. The shared loader also reads a plain `y` or `n` as a boolean,
/// which YAML 1.1 as PyYAML implements it does not: inside a loop collection `[x, y]` is two strings.
trait PyStr {
    fn pystr(&self) -> Option<&str>;
}

impl PyStr for Node {
    fn pystr(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar { value, plain: true } if value.eq_ignore_ascii_case("y") || value.eq_ignore_ascii_case("n") => Some(value),
            _ => self.as_str(),
        }
    }
}

/// An expansion that failed: cfn-lint reports it as E0001 at this position.
pub struct Failure {
    pub message: String,
    pub start: Pos,
    pub end: Pos,
}

/// True when the template declares `AWS::LanguageExtensions` (a string or a list that holds it).
/// E1031 `ToJsonString.fn_tojsonstring` without the transform: the function fails at once, even in composite
/// validation, so a SAM event that holds it no longer matches its own `anyOf` branch (E3017 and its sub-errors).
pub fn fn_tojsonstring<'t>() -> Vec<crate::schema::VError<'t>> {
    vec![crate::schema::VError { rule: Some("E1031"), ..crate::schema::VError::new("Fn::ToJsonString is not supported without 'AWS::LanguageExtensions' transform") }]
}

pub fn applies(t: &Node) -> bool {
    let Some(tr) = t.get("Transform") else { return false };
    tr.pystr() == Some(LE) || tr.items().iter().any(|x| x.pystr() == Some(LE))
}

const LE: &str = "AWS::LanguageExtensions";

/// Expand the template. `Err` is the E0001 cfn-lint would report; no other rule runs then.
pub fn apply(t: &Node) -> Result<Node, Failure> {
    apply_named(t).map(|(n, _)| n)
}

/// [`apply`], with the random names it made up for unresolvable collections: cfn-lint draws its own from an unseeded
/// `random`, so a finding that quotes one can never be reproduced and is better left out.
pub fn apply_named(t: &Node) -> Result<(Node, Vec<String>), Failure> {
    let mut cx = Cx { tpl: t, account_id: None, cache: HashMap::new(), rng: 0x9E37_79B9_7F4A_7C15, names: Vec::new(), expanded: 0 };
    let n = walk(&mut cx, t, &Vec::new()).map_err(|f| Failure {
        message: format!("Error transforming template: {}", f.msg),
        start: f.at.0,
        end: f.at.1,
    })?;
    Ok((n, cx.names))
}

// ---------------------------------------------------------------- errors

/// A Python exception: `resolve` is cfn-lint's `_ResolveError` (caught inside the port), the rest end the transform.
struct Fail {
    resolve: bool,
    msg: String,
    at: (Pos, Pos),
}

const ONE: Pos = Pos { line: 1, col: 1 };

/// Marks an exception carries: only strings, mappings and lists have them (cfn-lint's `str_node`, `dict_node`, `list_node`).
fn marks(n: &Node) -> (Pos, Pos) {
    if n.is_map() || n.is_seq() || n.pystr().is_some() { (n.start, n.end) } else { (ONE, ONE) }
}

fn resolve(msg: &str, key: &Node) -> Fail {
    Fail { resolve: true, msg: msg.to_string(), at: marks(key) }
}

/// `_ValueError` and `_TypeError`: positioned at their key.
/// A short tag (`!Ref x`, `!FindInMap [..]`) is a one-key mapping whose key and value sit on the tag node.
fn is_short(m: &Node) -> bool {
    matches!(m.entries(), [(k, v)] if k.start == m.start && v.start == m.start)
}

/// The value inside a short tag is a plain Python list or string in cfn-lint, with no marks.
fn fatal_inner(msg: &str, v: &Node, short: bool) -> Fail {
    if short && !v.is_map() { Fail { resolve: false, msg: msg.to_string(), at: (ONE, ONE) } } else { fatal(msg.to_string(), v) }
}

fn fatal(msg: String, key: &Node) -> Fail {
    Fail { resolve: false, msg, at: marks(key) }
}

/// Any other Python exception: cfn-lint reports it without a position (line 1, column 1).
fn generic(msg: String) -> Fail {
    Fail { resolve: false, msg, at: (ONE, Pos { line: 1, col: 2 }) }
}

// ---------------------------------------------------------------- Python values over Node

#[derive(PartialEq, Clone, Copy)]
enum T {
    Str,
    Bool,
    Int,
    Float,
    Null,
    List,
    Dict,
}

fn ty(n: &Node) -> T {
    match &n.kind {
        Kind::Map(_) => T::Dict,
        Kind::Seq(_) => T::List,
        Kind::Scalar { value, .. } => {
            if n.pystr().is_some() {
                return T::Str;
            }
            match value.to_ascii_lowercase().as_str() {
                "" | "~" | "null" => T::Null,
                "true" | "yes" | "on" | "false" | "no" | "off" => T::Bool,
                v if v.contains(['.', 'e']) => T::Float,
                _ => T::Int,
            }
        }
    }
}

/// The class name Python puts in an error message (cfn-lint's loader classes for strings, mappings and lists).
fn tyname(n: &Node) -> &'static str {
    match ty(n) {
        T::Str => "str_node",
        T::Bool => "bool",
        T::Int => "int",
        T::Float => "float",
        T::Null => "NoneType",
        T::List => "list_node",
        T::Dict => "dict_node",
    }
}

/// Whether a mapping key equals the Python int `i` (an int, a float or a bool key compares by value).
fn index_key(k: &Node, i: usize) -> bool {
    let Kind::Scalar { value, .. } = &k.kind else { return false };
    match ty(k) {
        T::Int => value.replace('_', "").parse::<i64>().is_ok_and(|v| v == i as i64),
        T::Float => value.parse::<f64>().is_ok_and(|v| v == i as f64),
        T::Bool => i == usize::from(matches!(value.to_ascii_lowercase().as_str(), "true" | "yes" | "on")),
        _ => false,
    }
}

fn truthy(n: &Node) -> bool {
    match &n.kind {
        Kind::Map(m) => !m.is_empty(),
        Kind::Seq(s) => !s.is_empty(),
        Kind::Scalar { value, .. } => match ty(n) {
            T::Str => !value.is_empty(),
            T::Null => false,
            T::Bool => matches!(value.to_ascii_lowercase().as_str(), "true" | "yes" | "on"),
            T::Float => value.replace('_', "").parse::<f64>().map(|f| f != 0.0).unwrap_or(true),
            _ => value.trim_start_matches(['-', '+']).chars().any(|c| c != '0' && c != '_'),
        },
    }
}

fn is_scalar(n: &Node) -> bool {
    matches!(ty(n), T::Str | T::Bool | T::Int | T::Float)
}

fn text(v: &str) -> Node {
    Node { kind: Kind::Scalar { value: v.to_string(), plain: false }, start: Pos::default(), end: Pos::default() }
}

fn int(v: &str) -> Node {
    Node { kind: Kind::Scalar { value: v.to_string(), plain: true }, start: Pos::default(), end: Pos::default() }
}

fn null() -> Node {
    int("null")
}

fn list(v: Vec<Node>) -> Node {
    Node { kind: Kind::Seq(v), start: Pos::default(), end: Pos::default() }
}

fn dict(v: Vec<(Node, Node)>) -> Node {
    Node { kind: Kind::Map(v), start: Pos::default(), end: Pos::default() }
}

/// Python `==` between two dictionary keys.
fn key_eq(a: &Node, b: &Node) -> bool {
    match (a.pystr(), b.pystr()) {
        (Some(x), Some(y)) => x == y,
        (None, None) => is_scalar(a) && is_scalar(b) && matches!(&a.kind, Kind::Scalar { value: x, .. } if matches!(&b.kind, Kind::Scalar { value: y, .. } if x == y)),
        _ => false,
    }
}

/// Using a value as a dictionary key: lists and mappings are unhashable.
fn hashable(n: &Node) -> Result<(), Fail> {
    if n.is_map() || n.is_seq() { Err(generic(format!("unhashable type: '{}'", tyname(n)))) } else { Ok(()) }
}

fn dict_get<'a>(entries: &'a [(Node, Node)], key: &Node) -> Option<&'a Node> {
    entries.iter().find(|(k, _)| key_eq(k, key)).map(|(_, v)| v)
}

/// `d[k] = v`: an existing key keeps its place (and its key object), a new key goes last.
/// `obj[k] = val`. The key a short-form tag creates (`!Ref x` -> `{"Ref": x}`) is a plain string in cfn-lint, with no
/// marks; here it shares its value's span (`schema::key_position`). Once the value is replaced by one placed elsewhere
/// (`!Ref {"Fn::Sub": "x"}` -> `{"Ref": "x"}`), the key is left with no position at all.
fn dict_set(d: &mut Vec<(Node, Node)>, key: Node, val: Node) {
    match d.iter_mut().find(|(k, _)| key_eq(k, &key)) {
        Some(slot) => {
            if slot.0.start == slot.1.start && slot.0.end == slot.1.end && (val.start != slot.1.start || val.end != slot.1.end) {
                (slot.0.start, slot.0.end) = (Pos::default(), Pos::default());
            }
            slot.1 = val;
        }
        None => d.push((key, val)),
    }
}

fn dict_del(d: &mut Vec<(Node, Node)>, key: &Node) {
    if let Some(i) = d.iter().position(|(k, _)| key_eq(k, key)) {
        d.remove(i);
    }
}

/// Python's `json.dumps` (ensure_ascii, default separators), which cfn-lint hashes for mapping-valued loop values.
fn json_dumps(n: &Node, out: &mut String) {
    json_dumps_sep(n, out, ", ", ": ");
}

/// `json.dumps(value, separators=(",", ":"))`: what `Fn::ToJsonString` resolves to (`_resolvers_cfn.to_json_string`).
pub fn json_compact(n: &Node) -> String {
    let mut out = String::new();
    json_dumps_sep(n, &mut out, ",", ":");
    out
}

fn json_dumps_sep(n: &Node, out: &mut String, item: &str, key: &str) {
    match &n.kind {
        Kind::Map(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                json_dumps_sep(k, out, item, key);
                out.push_str(key);
                json_dumps_sep(v, out, item, key);
            }
            out.push('}');
        }
        Kind::Seq(s) => {
            out.push('[');
            for (i, v) in s.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                json_dumps_sep(v, out, item, key);
            }
            out.push(']');
        }
        Kind::Scalar { value, .. } => match ty(n) {
            T::Str => {
                out.push('"');
                for c in value.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        '\u{8}' => out.push_str("\\b"),
                        '\u{c}' => out.push_str("\\f"),
                        c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                            let mut buf = [0u16; 2];
                            for u in c.encode_utf16(&mut buf) {
                                out.push_str(&format!("\\u{:04x}", u));
                            }
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            T::Null => out.push_str("null"),
            T::Bool => out.push_str(if truthy(n) { "true" } else { "false" }),
            _ => out.push_str(value),
        },
    }
}

/// MD5, only to name loop values that are mappings the way cfn-lint does (first 4 hex digits).
fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11,
        16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_le_bytes());
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk.chunks(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut hex = String::new();
    for w in [a0, b0, c0, d0] {
        for byte in w.to_le_bytes() {
            hex.push_str(&format!("{byte:02x}"));
        }
    }
    hex
}

// ---------------------------------------------------------------- shared state and Fn::Sub text

/// Loop variables in insertion order; the flag says the name is a string (a `Ref` only matches those).
type Params = Vec<(String, bool, Node)>;

fn param<'a>(p: &'a Params, name: &str) -> Option<&'a Node> {
    p.iter().find(|(k, is_str, _)| *is_str && k == name).map(|(_, _, v)| v)
}

struct Cx<'a> {
    tpl: &'a Node,
    /// cfn-lint's module-level `_ACCOUNT_ID`, learnt when a `Fn::FindInMap` is keyed by `AWS::AccountId`.
    account_id: Option<String>,
    cache: HashMap<String, Vec<Node>>,
    rng: u64,
    names: Vec<String>,
    /// `_Transform._expanded_nodes`: what every `Fn::ForEach` of the template has made so far.
    expanded: u64,
}

/// `_MAX_EXPANDED_NODES` of the transform.
const MAX_EXPANDED_NODES: u64 = 250_000;

/// `_node_count`: a value and every value under it.
fn node_count(n: &Node) -> u64 {
    1 + n.items().iter().map(node_count).sum::<u64>() + n.entries().iter().map(|(_, v)| node_count(v)).sum::<u64>()
}

impl Cx<'_> {
    /// Seven letters: cfn-lint uses `random.choices`, so these names are not reproducible in the original either.
    fn random_name(&mut self) -> String {
        let name: String = (0..7)
            .map(|_| {
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                let i = (self.rng % 52) as u8;
                (if i < 26 { b'a' + i } else { b'A' + i - 26 }) as char
            })
            .collect();
        self.names.push(name.clone());
        name
    }
}

/// Does `s` hold a `<sigil>{ name }` (cfn-lint's `\${\s*([^!\s].*?)\s*}` and `&{\s*[^!\s].*?\s*}`)?
fn has_sigil(s: &str, sigil: char) -> bool {
    let pat = format!("{sigil}{{");
    let mut from = 0;
    while let Some(i) = s[from..].find(&pat) {
        let after = &s[from + i + 2..];
        let body = after.trim_start();
        if let Some(c) = body.chars().next()
            && c != '!'
        {
            let rest = &body[c.len_utf8()..];
            if let Some(close) = rest.find('}')
                && !rest[..close].trim_end().contains('\n')
            {
                return true;
            }
        }
        from += i + 1;
    }
    false
}

fn has_variables(s: &str) -> bool {
    has_sigil(s, '$') || has_sigil(s, '&')
}

/// `_replace_string_params`: substitute loop variables into a string; the flag is "no variable is left".
fn replace(s: &str, params: &Params) -> Result<(bool, String), Fail> {
    if !has_variables(s) {
        return Ok((true, s.to_string()));
    }
    let mut new_s = s.to_string();
    for (k, _, v) in params {
        let value = match ty(v) {
            T::Str => v.pystr().unwrap_or_default().to_string(),
            T::Dict => {
                let mut j = String::new();
                json_dumps(v, &mut j);
                md5_hex(j.as_bytes())[..4].to_string()
            }
            // cfn-lint 1.64 writes a boolean as `true`/`false` and a number as `str()` of it
            T::Bool => if matches!(crate::schema::py(v), crate::schema::Py::Bool(true)) { "true" } else { "false" }.to_string(),
            T::Int | T::Float => crate::schema::py(v).repr(),
            // the `regex` module cannot take anything else as a replacement
            _ => return Err(generic("<built-in function __import__> returned a result with an exception set".into())),
        };
        new_s = new_s.replace(&format!("${{{k}}}"), &value);
        let alnum: String = value.chars().filter(char::is_ascii_alphanumeric).collect();
        new_s = new_s.replace(&format!("&{{{k}}}"), &alnum);
    }
    Ok((!has_variables(&new_s), new_s))
}

/// The same on a string node: the new node keeps the position of the old one.
fn replace_node(n: &Node, params: &Params) -> Result<(bool, Node), Fail> {
    let Some(s) = n.pystr() else {
        return Err(generic(format!("a bytes-like object is required, not '{}'", tyname(n))));
    };
    let (only, new_s) = replace(s, params)?;
    if new_s == s {
        return Ok((only, n.clone()));
    }
    Ok((only, Node { kind: Kind::Scalar { value: new_s, plain: false }, start: n.start, end: n.end }))
}

// ---------------------------------------------------------------- Fn::ForEach values

#[derive(Clone)]
struct Fv {
    hash: String,
    k: K,
}

#[derive(Clone)]
enum K {
    /// `None` is a falsy value: cfn-lint never sets the attribute, so reading it is an `AttributeError`.
    Plain(Option<Node>),
    Ref { r: Box<Fv>, obj: Node },
    Map { m: Vec<Fv>, default: Option<Box<Fv>>, obj: Node },
    If { obj: Node },
    Default { one: Option<Box<Fv>>, many: Option<Vec<Fv>> },
    /// cfn-lint 1.64 `_ForEachValueFnJoin`: the values are a list of values or one value (that must give a list).
    Join { delimiter: Box<Fv>, values: Result<Vec<Fv>, Box<Fv>>, obj: Node },
    /// cfn-lint 1.64 `_ForEachValueFnSplit`.
    Split { delimiter: Box<Fv>, source: Box<Fv>, obj: Node },
}

impl Fv {
    fn class(&self) -> &'static str {
        match self.k {
            K::Plain(_) => "_ForEachValue",
            K::Ref { .. } => "_ForEachValueRef",
            K::Map { .. } => "_ForEachValueFnFindInMap",
            K::If { .. } => "_ForEachValueFnIf",
            K::Default { .. } => "_FnFindInMapDefaultValue",
            K::Join { .. } => "_ForEachValueFnJoin",
            K::Split { .. } => "_ForEachValueFnSplit",
        }
    }

    /// `_ForEachValue.create`.
    fn create(obj: &Node) -> Result<Fv, Fail> {
        let hash = repr(obj);
        if is_scalar(obj) {
            // cfn-lint 1.64 `if value is not None` (1.63 `if value`: a falsy scalar had no `_value`)
            return Ok(Fv { hash, k: K::Plain(Some(obj.clone())) });
        }
        if obj.is_map() {
            if obj.entries().len() != 1 {
                return Err(fatal("Object must have only one key".into(), obj));
            }
            let (k, v) = &obj.entries()[0];
            match k.pystr() {
                Some("Ref") => {
                    if !(v.pystr().is_some() || v.is_map()) {
                        return Err(fatal_inner("Fn::Ref should be a list", v, is_short(obj)));
                    }
                    return Ok(Fv { hash, k: K::Ref { r: Box::new(Fv::create(v)?), obj: v.clone() } });
                }
                Some("Fn::FindInMap") => return Fv::find_in_map(hash, v, is_short(obj)),
                Some("Fn::If") => {
                    if !v.is_seq() || v.items().len() != 3 {
                        return Err(fatal_inner("Fn::If should be a list of 3 elements", v, is_short(obj)));
                    }
                    Fv::create(&v.items()[0])?;
                    return Ok(Fv { hash, k: K::If { obj: v.clone() } });
                }
                Some("Fn::Join") => {
                    if !v.is_seq() || v.items().len() != 2 {
                        return Err(fatal_inner("Fn::Join should be a list of 2 elements", v, is_short(obj)));
                    }
                    let delimiter = Box::new(Fv::create(&v.items()[0])?);
                    let list = &v.items()[1];
                    let values = if list.is_seq() { Ok(list.items().iter().map(Fv::create).collect::<Result<_, _>>()?) } else { Err(Box::new(Fv::create(list)?)) };
                    return Ok(Fv { hash, k: K::Join { delimiter, values, obj: v.clone() } });
                }
                Some("Fn::Split") => {
                    if !v.is_seq() || v.items().len() != 2 {
                        return Err(fatal_inner("Fn::Split should be a list of 2 elements", v, is_short(obj)));
                    }
                    let delimiter = Box::new(Fv::create(&v.items()[0])?);
                    let source = Box::new(Fv::create(&v.items()[1])?);
                    return Ok(Fv { hash, k: K::Split { delimiter, source, obj: v.clone() } });
                }
                _ => {}
            }
        }
        Err(fatal(format!("Unsupported value {}", repr(obj)), obj))
    }

    fn find_in_map(hash: String, obj: &Node, short: bool) -> Result<Fv, Fail> {
        if !obj.is_seq() {
            return Err(fatal_inner("Fn::FindInMap should be a list", obj, short));
        }
        let items = obj.items();
        if items.len() != 3 && items.len() != 4 {
            return Err(fatal_inner("Fn::FindInMap requires a list of 3 or 4 values", obj, short));
        }
        let m = vec![Fv::create(&items[0])?, Fv::create(&items[1])?, Fv::create(&items[2])?];
        let default = match items.get(3) {
            Some(d) => Some(Box::new(Fv::default_value(d)?)),
            None => None,
        };
        Ok(Fv { hash, k: K::Map { m, default, obj: obj.clone() } })
    }

    /// `_FnFindInMapDefaultValue`: an object with the single key `DefaultValue`.
    fn default_value(d: &Node) -> Result<Fv, Fail> {
        let hash = repr(d);
        if !d.is_map() {
            return Err(fatal("Fn::FindInMap parameter must be an object with key 'DefaultValue'".into(), d));
        }
        let only = "Fn::FindInMap parameter only supports 'DefaultValue'";
        if d.entries().len() != 1 {
            return Err(fatal(only.into(), d));
        }
        let (k, v) = &d.entries()[0];
        if k.pystr() != Some("DefaultValue") {
            return Err(fatal(only.into(), d));
        }
        let k = if v.is_seq() {
            K::Default { one: None, many: Some(v.items().iter().map(Fv::create).collect::<Result<_, _>>()?) }
        } else {
            K::Default { one: Some(Box::new(Fv::create(v)?)), many: None }
        };
        Ok(Fv { hash, k })
    }

    /// `.value(cfn, params, only_params)` with the original's defaults.
    fn value(&self, cx: &mut Cx, params: &Params, only_params: bool) -> Result<Node, Fail> {
        self.value4(cx, params, only_params, true)
    }

    fn value4(&self, cx: &mut Cx, params: &Params, only_params: bool, on_fail_default: bool) -> Result<Node, Fail> {
        match &self.k {
            K::Plain(v) => v.clone().ok_or_else(|| generic("'_ForEachValue' object has no attribute '_value'".into())),
            K::If { obj } => Err(resolve("Can't resolve Fn::If", obj)),
            K::Default { one, many } => match many {
                Some(items) => {
                    let mut out = Vec::new();
                    for i in items {
                        out.push(i.value(cx, params, only_params)?);
                    }
                    Ok(list(out))
                }
                None => one.as_ref().expect("default value").value(cx, params, only_params),
            },
            K::Ref { r, obj } => self.ref_value(r, obj, cx, params, only_params),
            K::Join { delimiter, values, obj } => {
                let d = delimiter.value(cx, params, only_params)?;
                let vs = match values {
                    Ok(items) => {
                        let mut out = Vec::new();
                        for i in items {
                            out.push(i.value(cx, params, only_params)?);
                        }
                        Some(out)
                    }
                    Err(one) => {
                        let v = one.value(cx, params, only_params)?;
                        v.is_seq().then(|| v.items().to_vec())
                    }
                };
                let cant = || resolve("Can't resolve Fn::Join", obj);
                let (Some(d), Some(vs)) = (d.pystr().filter(|_| ty(&d) == T::Str), vs) else { return Err(cant()) };
                let parts: Option<Vec<&str>> = vs.iter().map(|v| v.pystr().filter(|_| ty(v) == T::Str)).collect();
                let Some(parts) = parts else { return Err(cant()) };
                Ok(text(&parts.join(d)))
            }
            K::Split { delimiter, source, obj } => {
                let d = delimiter.value(cx, params, only_params)?;
                let src = source.value(cx, params, only_params)?;
                let cant = || resolve("Can't resolve Fn::Split", obj);
                let (Some(d), Some(src)) = (d.pystr().filter(|_| ty(&d) == T::Str), src.pystr().filter(|_| ty(&src) == T::Str)) else { return Err(cant()) };
                // `str.split("")` raises
                if d.is_empty() {
                    return Err(generic("empty separator".into()));
                }
                Ok(list(src.split(d).map(text).collect()))
            }
            K::Map { .. } => self.map_value(cx, params, only_params, on_fail_default),
        }
    }

    fn ref_value(&self, r: &Fv, obj: &Node, cx: &mut Cx, params: &Params, only_params: bool) -> Result<Node, Fail> {
        let v = r.value(cx, params, false)?;
        let cant = || resolve("Can't resolve Fn::Ref", obj);
        let Some(name) = v.pystr() else { return Err(cant()) };
        if let Some(x) = param(params, name) {
            return Ok(x.clone());
        }
        if only_params {
            return Err(cant());
        }
        let (region, partition, account) = ("us-east-1", "aws", "123456789012");
        match name {
            "AWS::Region" => return Ok(text(region)),
            "AWS::AccountId" => return cx.account_id.as_deref().map(text).ok_or_else(cant),
            "AWS::NotificationARNs" => return Ok(list(vec![text(&format!("arn:{partition}:sns:{region}:{account}:notification"))])),
            "AWS::NoValue" => return Ok(null()),
            "AWS::Partition" => return Ok(text(partition)),
            "AWS::StackId" => {
                return Ok(text(&format!("arn:{partition}:cloudformation:{region}:{account}:stack/teststack/51af3dc0-da77-11e4-872e-1234567db123")));
            }
            "AWS::StackName" => return Ok(text("teststack")),
            "AWS::URLSuffix" => return Ok(text("amazonaws.com")),
            _ => {}
        }
        let params_section = cx.tpl.get("Parameters");
        if let Some(section) = params_section.filter(|s| !s.is_map()) {
            // `cfn.template.get("Parameters", {}).get(v)` on a section that is not a mapping
            return Err(generic(format!("'{}' object has no attribute 'get'", tyname(section))));
        }
        let Some(p) = params_section.and_then(|s| dict_get(s.entries(), &text(name))).filter(|p| truthy(p)) else { return Err(cant()) };
        if !p.is_map() {
            return Err(generic(format!("'{}' object has no attribute 'get'", tyname(p))));
        }
        let t = p.get("Type").cloned().unwrap_or_else(|| text("String"));
        let Some(ts) = t.pystr() else {
            return Err(generic(format!("'{}' object has no attribute 'startswith'", tyname(&t))));
        };
        if ts.starts_with("AWS::SSM::Parameter") {
            return Err(cant());
        }
        let is_list = ts.contains("List");
        let split = |n: &Node| -> Result<Node, Fail> {
            let Some(s) = n.pystr() else {
                return Err(generic(format!("'{}' object has no attribute 'split'", tyname(n))));
            };
            Ok(list(s.split(',').map(|x| text(x.trim())).collect()))
        };
        if let Some(default) = p.get("Default").filter(|d| truthy(d)) {
            return if is_list { split(default) } else { Ok(default.clone()) };
        }
        let allowed = p.get("AllowedValues").cloned().unwrap_or_else(|| list(Vec::new()));
        let first = match &allowed.kind {
            Kind::Seq(s) => s.first().cloned(),
            Kind::Map(m) if !m.is_empty() => return Err(generic("0".into())),
            Kind::Scalar { value, .. } if ty(&allowed) == T::Str => value.chars().next().map(|c| text(&c.to_string())),
            Kind::Scalar { .. } => return Err(generic(format!("object of type '{}' has no len()", tyname(&allowed)))),
            _ => None,
        };
        if let Some(first) = first {
            return if is_list { split(&first) } else { Ok(first) };
        }
        if is_list {
            let select = |i: &str| dict(vec![(text("Fn::Select"), list(vec![int(i), dict(vec![(text("Ref"), text(name))])]))]);
            return Ok(list(vec![select("0"), select("1")]));
        }
        Err(cant())
    }

    /// `_ForEachValueFnFindInMap.value`.
    fn map_value(&self, cx: &mut Cx, params: &Params, only_params: bool, on_fail_default: bool) -> Result<Node, Fail> {
        let K::Map { m, default, obj } = &self.k else { unreachable!() };
        let tpl: &Node = cx.tpl;
        // `cfn.template.get("Mappings", {}).get(...)`: on a section that is not a mapping the method lookup raises before
        // its argument runs, the `except` then calls `.keys()` on it, which raises out of the transform (E0001; lot 212
        // lo/015721: `Mappings: 99999999999`)
        if let Some(section) = tpl.get("Mappings").filter(|m| !m.is_map()) {
            return Err(generic(format!("'{}' object has no attribute 'keys'", tyname(section))));
        }
        let mappings: &[(Node, Node)] = tpl.get("Mappings").map(Node::entries).unwrap_or(&[]);
        let mut t = m.clone();
        let cant = || resolve("Can't resolve Fn::FindInMap", obj);
        let has_default = default.is_some() && on_fail_default;
        let ignore_resolve = |r: Result<(), Fail>| match r {
            Err(f) if !f.resolve => Err(f),
            _ => Ok(()),
        };

        let mut mapping: Option<&Node> = None;
        match t[0].value(cx, params, only_params) {
            Ok(v) if hashable(&v).is_ok() => mapping = dict_get(mappings, &v).filter(|x| ty(x) != T::Null),
            _ => {
                if mappings.len() == 1 {
                    mapping = Some(&mappings[0].1);
                }
            }
        }

        if mapping.is_none() {
            ignore_resolve((|| {
                if t[1].value(cx, params, only_params)?.pystr().is_some() {
                    for (k, v) in mappings {
                        if v.is_map() {
                            let probe = t[1].value(cx, params, false)?;
                            hashable(&probe)?;
                            if dict_get(v.entries(), &probe).is_some() {
                                t[0] = Fv::create(k)?;
                                mapping = Some(v);
                                break;
                            }
                        }
                    }
                }
                Ok(())
            })())?;
        }

        if mapping.is_none() {
            ignore_resolve((|| {
                if t[2].value(cx, params, only_params)?.pystr().is_some() {
                    for (m1, mv1) in mappings {
                        if mv1.is_map() {
                            for (k1, kv1) in mv1.entries() {
                                if kv1.is_map() {
                                    let probe = t[2].value(cx, params, only_params)?;
                                    hashable(&probe)?;
                                    if dict_get(kv1.entries(), &probe).is_some() {
                                        t[1] = Fv::create(k1)?;
                                        t[0] = Fv::create(m1)?;
                                        mapping = Some(mv1);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(())
            })())?;
        }

        if let Some(mapping) = mapping.filter(|x| truthy(x))
            && let Err(e) = t[1].value(cx, params, only_params)
        {
            {
                if !e.resolve {
                    return Err(e);
                }
                ignore_resolve((|| {
                    let two = t[2].value(cx, params, only_params)?;
                    if !mapping.is_map() {
                        return Err(generic(format!("'{}' object has no attribute 'items'", tyname(mapping))));
                    }
                    let mut max_length: i64 = -1;
                    for (k, v) in mapping.entries() {
                        if !v.is_map() {
                            continue;
                        }
                        hashable(&two)?;
                        let Some(hit) = dict_get(v.entries(), &two) else { continue };
                        if hit.is_seq() && hit.items().len() as i64 <= max_length {
                            continue;
                        }
                        if let K::Ref { r, .. } = &t[1].k {
                            match &r.k {
                                K::Plain(Some(n)) => {
                                    if n.pystr() == Some("AWS::AccountId") {
                                        cx.account_id = k.pystr().map(str::to_string);
                                    }
                                }
                                _ => return Err(generic(format!("'{}' object has no attribute '_value'", r.class()))),
                            }
                        }
                        t[1] = Fv::create(k)?;
                        if hit.is_seq() {
                            max_length = hit.items().len() as i64;
                        }
                    }
                    Ok(())
                })())?;
            }
        }

        if let Some(mapping) = mapping.filter(|x| truthy(x)) {
            let first = (|| -> Result<Node, Fail> {
                // `mapping.get(...)` looks the method up before its argument is evaluated.
                if !mapping.is_map() {
                    return Err(generic(format!("'{}' object has no attribute 'get'", tyname(mapping))));
                }
                let a = t[1].value(cx, params, only_params)?;
                hashable(&a)?;
                let level = match dict_get(mapping.entries(), &a) {
                    Some(l) => l.clone(),
                    None => dict(Vec::new()),
                };
                if !level.is_map() {
                    return Err(generic(format!("'{}' object has no attribute 'get'", tyname(&level))));
                }
                let b = t[2].value(cx, params, only_params)?;
                hashable(&b)?;
                match dict_get(level.entries(), &b).filter(|x| ty(x) != T::Null) {
                    Some(v) => Ok(v.clone()),
                    None => Err(cant()),
                }
            })();
            return match first {
                Ok(v) => Ok(v),
                Err(e) if !e.resolve => Err(e),
                Err(_) => {
                    if has_default {
                        return default.as_ref().expect("default").value(cx, params, only_params);
                    }
                    if matches!(t[2].k, K::Ref { .. } | K::Map { .. }) {
                        let found = (|| -> Result<Option<Node>, Fail> {
                            let a = t[1].value(cx, params, only_params)?;
                            hashable(&a)?;
                            let level = match dict_get(mapping.entries(), &a) {
                                Some(l) => l.clone(),
                                None => dict(Vec::new()),
                            };
                            if !level.is_map() {
                                return Err(generic(format!("'{}' object has no attribute 'items'", tyname(&level))));
                            }
                            Ok(level.entries().iter().find(|(_, v)| v.is_seq()).map(|(_, v)| v.clone()))
                        })();
                        match found {
                            Ok(Some(v)) => return Ok(v),
                            Ok(None) => {}
                            Err(e) if !e.resolve => return Err(e),
                            Err(_) => {}
                        }
                    }
                    Err(cant())
                }
            };
        }
        if has_default {
            return default.as_ref().expect("default").value(cx, params, only_params);
        }
        Err(cant())
    }
}

// ---------------------------------------------------------------- Fn::ForEach

struct Collection {
    items: Vec<Fv>,
    func: Option<Fv>,
    obj: Node,
}

impl Collection {
    fn new(obj: &Node) -> Result<Collection, Fail> {
        if obj.is_seq() {
            let items = obj.items().iter().map(Fv::create).collect::<Result<Vec<_>, _>>()?;
            return Ok(Collection { items, func: None, obj: obj.clone() });
        }
        if obj.is_map() {
            return Ok(Collection { items: Vec::new(), func: Some(Fv::create(obj)?), obj: obj.clone() });
        }
        Err(fatal("Collection must be a list or an object".into(), obj))
    }
}

enum St {
    Start,
    Items(usize),
    Resolved(Vec<Node>, usize),
    Fresh(usize),
    Cached(usize),
    Done,
}

/// The values of a collection, handed out one at a time like the original's generator (the cache can grow in between).
struct Values<'a> {
    c: &'a Collection,
    st: St,
}

impl Values<'_> {
    fn next(&mut self, cx: &mut Cx, params: &Params) -> Result<Option<Node>, Fail> {
        loop {
            match &mut self.st {
                St::Start => {
                    if !self.c.items.is_empty() {
                        self.st = St::Items(0);
                    } else if let Some(f) = &self.c.func {
                        match f.value(cx, params, false) {
                            Ok(values) if ty(&values) != T::Null => {
                                if !values.is_seq() {
                                    return Err(fatal("Fn::ForEach collection must return a list".into(), &self.c.obj));
                                }
                                self.st = St::Resolved(values.items().to_vec(), 0);
                            }
                            Ok(_) => return Err(resolve("Fn::ForEach could not be resolved", &self.c.obj)),
                            Err(e) if !e.resolve => return Err(e),
                            Err(_) => {
                                self.st = if cx.cache.contains_key(&f.hash) {
                                    St::Cached(0)
                                } else {
                                    cx.cache.insert(f.hash.clone(), Vec::new());
                                    St::Fresh(0)
                                };
                            }
                        }
                    } else {
                        return Err(resolve("Fn::ForEach could not be resolved", &self.c.obj));
                    }
                }
                St::Items(i) => {
                    let Some(item) = self.c.items.get(*i) else {
                        self.st = St::Done;
                        continue;
                    };
                    *i += 1;
                    return match item.value(cx, &Vec::new(), false) {
                        Ok(v) => Ok(Some(v)),
                        Err(e) if !e.resolve => Err(e),
                        Err(_) => {
                            let name = cx.random_name();
                            cx.cache.insert(item.hash.clone(), name.chars().map(|c| text(&c.to_string())).collect());
                            Ok(Some(text(&name)))
                        }
                    };
                }
                St::Resolved(vals, i) => {
                    let Some(v) = vals.get(*i) else {
                        self.st = St::Done;
                        continue;
                    };
                    *i += 1;
                    if matches!(ty(v), T::Str | T::Dict) {
                        return Ok(Some(v.clone()));
                    }
                    return Err(fatal(
                        "Fn::ForEach collection value must be a (<class 'str'>, <class 'int'>, <class 'float'>, <class 'bool'>)".into(),
                        &self.c.obj,
                    ));
                }
                St::Fresh(n) => {
                    if *n >= 2 {
                        self.st = St::Done;
                        continue;
                    }
                    *n += 1;
                    let name = text(&cx.random_name());
                    cx.cache.entry(self.c.func.as_ref().expect("fn").hash.clone()).or_default().push(name.clone());
                    return Ok(Some(name));
                }
                St::Cached(i) => {
                    let got = cx.cache.get(&self.c.func.as_ref().expect("fn").hash).and_then(|v| v.get(*i)).cloned();
                    *i += 1;
                    match got {
                        Some(v) => return Ok(Some(v)),
                        None => self.st = St::Done,
                    }
                }
                St::Done => return Ok(None),
            }
        }
    }
}

fn is_for_each(k: &str) -> bool {
    // Python's `$` also matches before a final newline
    let k = k.strip_suffix('\n').unwrap_or(k);
    k.strip_prefix("Fn::ForEach::").is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_alphanumeric()))
}

// ---------------------------------------------------------------- the walk

fn walk(cx: &mut Cx, item: &Node, params: &Params) -> Result<Node, Fail> {
    match &item.kind {
        Kind::Map(entries) => walk_map(cx, item, entries, params),
        Kind::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for v in items {
                out.push(walk(cx, v, params)?);
            }
            Ok(Node { kind: Kind::Seq(out), start: item.start, end: item.end })
        }
        Kind::Scalar { .. } => Ok(item.clone()),
    }
}

fn walk_map(cx: &mut Cx, item: &Node, entries: &[(Node, Node)], params: &Params) -> Result<Node, Fail> {
    let mut obj: Vec<(Node, Node)> = entries.to_vec();
    // keys that mention a loop variable are renamed; the new key sits where the old one was
    if !params.is_empty() {
        for (k, v) in entries {
            let Some(ks) = k.pystr() else { continue };
            let (_, new_k) = replace(ks, params)?;
            if new_k != ks {
                dict_del(&mut obj, k);
                dict_set(&mut obj, Node { kind: Kind::Scalar { value: new_k, plain: false }, start: k.start, end: k.end }, v.clone());
            }
        }
    }
    let done = |obj: Vec<(Node, Node)>| Node { kind: Kind::Map(obj), start: item.start, end: item.end };
    let snapshot = obj.clone();
    for (k, v) in &snapshot {
        // `re.match(FUNCTION_FOR_EACH, k)` on a key that is not a string raises (a mapping with the key `1`)
        if params.is_empty() && k.pystr().is_none() && ty(k) != T::Str {
            return Err(generic(format!("a bytes-like object is required, not '{}'", tyname(k))));
        }
        let ks = k.pystr().unwrap_or_default();
        if k.pystr().is_some() && is_for_each(ks) {
            expand(cx, k, v, params, &mut obj)?;
        } else if ks == "Fn::ToJsonString" {
            return Ok(done(obj));
        } else if ks == "Fn::GetAtt" {
            if v.is_seq() || v.pystr().is_some() {
                let w = walk(cx, v, params)?;
                dict_set(&mut obj, k.clone(), w);
            }
        } else if ks == "Fn::Sub" {
            if v.pystr().is_some() {
                let (only, mut n) = replace_node(v, params)?;
                dict_set(&mut obj, k.clone(), n.clone());
                if only {
                    // `!Sub "x"` (its key spans what the value does): the tag's text is a plain string, with no marks
                    if k.start == v.start && k.end == v.end {
                        (n.start, n.end) = (Pos::default(), Pos::default());
                    }
                    return Ok(n);
                }
            }
            if v.is_seq() {
                let first = v.items().first().ok_or_else(|| generic("list index out of range".into()))?;
                let (only, n0) = replace_node(first, params)?;
                let mut rebuilt = v.items().to_vec();
                rebuilt[0] = n0.clone();
                if only {
                    dict_set(&mut obj, k.clone(), Node { kind: Kind::Seq(rebuilt), start: v.start, end: v.end });
                    return Ok(n0);
                }
                if rebuilt.len() == 2 {
                    rebuilt[1] = walk(cx, &v.items()[1], params)?;
                }
                dict_set(&mut obj, k.clone(), Node { kind: Kind::Seq(rebuilt), start: v.start, end: v.end });
            }
        } else if ks == "Fn::FindInMap" {
            let tried = Fv::find_in_map(repr(v), v, false).and_then(|fv| fv.value4(cx, params, true, false));
            if let Ok(found) = tried
                && (found.is_seq() || is_scalar(&found))
            {
                return Ok(found);
            }
            let walked = match &v.kind {
                Kind::Seq(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for el in items {
                        out.push(walk(cx, el, params)?);
                    }
                    Node { kind: Kind::Seq(out), start: v.start, end: v.end }
                }
                // `for i, el in enumerate(v): v[i] = ...`: an empty string never assigns; a mapping gains the key `i`
                // unless it already has it, and the next step of its iterator then raises.
                Kind::Scalar { .. } if ty(v) == T::Str && v.pystr().is_some_and(|s| !s.is_empty()) => return Err(generic("'str_node' object does not support item assignment".into())),
                Kind::Scalar { .. } if ty(v) == T::Str => v.clone(),
                Kind::Scalar { .. } => return Err(generic(format!("'{}' object is not iterable", tyname(v)))),
                Kind::Map(e) if (0..e.len()).any(|i| !e.iter().any(|(k, _)| index_key(k, i))) => return Err(generic("dictionary changed size during iteration".into())),
                Kind::Map(_) => v.clone(),
            };
            dict_set(&mut obj, k.clone(), walked);
        } else if ks == "Ref" {
            if let Some(name) = v.pystr() {
                if let Some(x) = param(params, name) {
                    return Ok(x.clone());
                }
            } else if v.is_map() {
                let r = walk(cx, v, params)?;
                if let Some(x) = r.pystr().and_then(|name| param(params, name)) {
                    return Ok(x.clone());
                }
                dict_set(&mut obj, k.clone(), r);
            }
        } else if ks == "Fn::If" {
            if v.is_seq() && v.items().len() == 3 {
                let rebuilt = vec![v.items()[0].clone(), walk(cx, &v.items()[1], params)?, walk(cx, &v.items()[2], params)?];
                dict_set(&mut obj, k.clone(), Node { kind: Kind::Seq(rebuilt), start: v.start, end: v.end });
            }
        } else {
            let sub = walk(cx, v, params)?;
            if ty(&sub) == T::Null {
                dict_del(&mut obj, k); // a null value disappears
            } else {
                dict_set(&mut obj, k.clone(), sub);
            }
        }
    }
    Ok(done(obj))
}

/// One `Fn::ForEach::Name: [identifier, collection, output]` entry: replaced by the output once per collection value.
fn expand(cx: &mut Cx, k: &Node, v: &Node, params: &Params, obj: &mut Vec<(Node, Node)>) -> Result<(), Fail> {
    if !v.is_seq() || v.items().len() != 3 {
        return Err(fatal("Fn::ForEach values must be a list of 3 elements".into(), k));
    }
    let items = v.items();
    Fv::create(&items[0])?;
    let collection = Collection::new(&items[1])?;
    if !items[2].is_map() {
        return Err(fatal("Output must be a dict".into(), &items[2]));
    }
    let mut values = Values { c: &collection, st: St::Start };
    let body = node_count(&items[2]);
    // the keys `obj` has: a loop can make tens of thousands
    let mut keys: std::collections::HashSet<String> = obj.iter().filter_map(|(k, _)| k.pystr().map(str::to_string)).collect();
    while let Some(value) = values.next(cx, params)? {
        cx.expanded += body;
        if cx.expanded > MAX_EXPANDED_NODES {
            return Err(fatal(format!("Fn::ForEach expansion exceeds the maximum size of {MAX_EXPANDED_NODES} nodes"), v));
        }
        hashable(&items[0])?;
        let mut inner = params.clone();
        let name = match &items[0].kind {
            Kind::Scalar { .. } if ty(&items[0]) == T::Bool => (if truthy(&items[0]) { "True" } else { "False" }).to_string(),
            Kind::Scalar { value, .. } => value.clone(),
            _ => String::new(),
        };
        let is_str = items[0].pystr().is_some();
        match inner.iter_mut().find(|(n, s, _)| *n == name && *s == is_str) {
            Some(slot) => slot.2 = value,
            None => inner.push((name, is_str, value)),
        }
        let flat = walk(cx, &items[2], &inner)?;
        let Kind::Map(entries) = &flat.kind else {
            return Err(generic(format!("'{}' object has no attribute 'items'", tyname(&flat))));
        };
        for (fk, fv) in entries {
            if match fk.pystr() { Some(k) => keys.insert(k.to_string()), None => dict_get(obj, fk).is_none() } {
                obj.push((fk.clone(), fv.clone()));
            } else {
                let shown = fk.pystr().map(str::to_string).unwrap_or_else(|| repr(fk));
                return Err(fatal(format!("Duplicate {shown} while doing transformation"), fk));
            }
        }
    }
    dict_del(obj, k);
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Every expected value below was produced by cfn-lint 1.61.0 on the same text (rules E0001 and W8001 only).
    use super::*;
    use crate::load::load;

    /// E0001 and W8001 lines of cfnrs on `body` (the transform line is added).
    fn lint(body: &str) -> Vec<String> {
        let t = load(&format!("Transform: AWS::LanguageExtensions\n{body}")).ok().flatten().unwrap();
        crate::rules::run(&t)
            .iter()
            .filter(|f| matches!(f.rule, "E0001" | "W8001"))
            .map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
            .collect()
    }

    fn conditions(collection: &str, key: &str, before: &str) -> String {
        format!("{before}Conditions:\n  Fn::ForEach::L:\n    - Id\n    - {collection}\n    - \"{key}\": !Equals [x, y]\nResources:\n  R:\n    Type: AWS::SNS::Topic\n")
    }

    #[test]
    fn md5_matches_the_known_digest() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn expanded_keys_keep_the_position_of_the_foreach_key() {
        assert_eq!(
            lint(&conditions("[a, b]", "C${Id}", "")),
            ["6:7:6:15:W8001:Condition Ca not used", "6:7:6:15:W8001:Condition Cb not used"]
        );
    }

    #[test]
    fn collections_from_parameters_mappings_and_pseudo_parameters() {
        let cdl = "Parameters:\n  P:\n    Type: CommaDelimitedList\n    Default: 'x, y'\n";
        assert_eq!(lint(&conditions("!Ref P", "C${Id}", cdl)), ["10:7:10:15:W8001:Condition Cx not used", "10:7:10:15:W8001:Condition Cy not used"]);
        let av = "Parameters:\n  P:\n    Type: List<String>\n    AllowedValues: ['m,n', o]\n";
        assert_eq!(lint(&conditions("!Ref P", "C${Id}", av)), ["10:7:10:15:W8001:Condition Cm not used", "10:7:10:15:W8001:Condition Cn not used"]);
        let map = "Mappings:\n  Mp:\n    k1:\n      kk: [a, b, c]\n      sc: v1\n    k2:\n      kk: [d]\n";
        assert_eq!(
            lint(&conditions("!FindInMap [Mp, k1, kk]", "C${Id}", map)),
            ["13:7:13:15:W8001:Condition Ca not used", "13:7:13:15:W8001:Condition Cb not used", "13:7:13:15:W8001:Condition Cc not used"]
        );
        assert_eq!(lint(&conditions("!FindInMap [Mp, k1, kk, {DefaultValue: [z1]}]", "C${Id}", map)).len(), 3);
        assert_eq!(lint(&conditions("!FindInMap [Mp, k9, kk, {DefaultValue: [z1, z2]}]", "C${Id}", map)).len(), 2);
        assert_eq!(
            lint(&conditions("[!Ref 'AWS::Region', !Ref 'AWS::StackName']", "C${Id}", "")),
            ["6:7:6:15:W8001:Condition Cus-east-1 not used", "6:7:6:15:W8001:Condition Cteststack not used"]
        );
        assert_eq!(lint(&conditions("!Ref 'AWS::NotificationARNs'", "C${Id}", "")), ["6:7:6:15:W8001:Condition Carn:aws:sns:us-east-1:123456789012:notification not used"]);
    }

    #[test]
    fn a_list_parameter_without_default_names_its_values_by_hash() {
        let p = "Parameters:\n  P:\n    Type: List<String>\n";
        assert_eq!(lint(&conditions("!Ref P", "C${Id}", p)), ["9:7:9:15:W8001:Condition Cf0c5 not used", "9:7:9:15:W8001:Condition Cbd78 not used"]);
    }

    #[test]
    fn an_unresolvable_collection_gives_two_names() {
        // cfn-lint's names come from an unseeded `random`: the findings that quote them are left out (lo/015602)
        let body = conditions("!Ref Nope", "C${Id}", "");
        assert!(lint(&body).is_empty());
        let t = load(&format!("Transform: AWS::LanguageExtensions\n{body}")).ok().flatten().unwrap();
        assert_eq!(apply_named(&t).ok().map(|(_, n)| n.len()), Some(2));
    }

    /// pc201_67: `Fn::FindInMap` walked as written (lo/014725, lo/017116) and a mapping that is a string (lo/005708).
    #[test]
    fn pc201_67_find_in_map_crashes_as_python_does() {
        let run = |y: &str| -> Vec<String> {
            let t = load(&format!("Transform: AWS::LanguageExtensions\n{y}")).ok().flatten().unwrap();
            crate::rules::run(&t).iter().filter(|f| f.rule == "E0001").map(|f| f.message.clone()).collect()
        };
        let res = |v: &str| format!("Resources:\n  B:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: {{Fn::FindInMap: {v}}}\n");
        assert!(run(&res("''")).is_empty());
        assert_eq!(run(&res("{Fn::ImportValue: x}")), ["Error transforming template: dictionary changed size during iteration"]);
        let each = "Parameters:\n  E: {Type: String}\nMappings:\n  Bk: abc\nResources:\n  Fn::ForEach::L:\n    - Id\n    - !FindInMap [Bk, !Ref E, Ids]\n    - T${Id}: {Type: AWS::SNS::Topic}\n";
        assert_eq!(run(each), ["Error transforming template: 'str_node' object has no attribute 'items'"]);
    }

    #[test]
    fn ampersand_keeps_only_letters_and_digits() {
        assert_eq!(
            lint(&conditions("[a-b, 'c d']", "C&{Id}x${Id}", "")),
            ["6:7:6:21:W8001:Condition Cabxa-b not used", "6:7:6:21:W8001:Condition Ccdxc d not used"]
        );
        // `${ Id }` with spaces is not the variable `${Id}`
        assert_eq!(lint(&conditions("[a]", "C${ Id }-${!Lit}", "")), ["6:7:6:25:W8001:Condition C${ Id }-${!Lit} not used"]);
    }

    #[test]
    fn nested_loops_and_a_loop_variable_that_is_not_in_scope() {
        let nested = "Conditions:\n  Fn::ForEach::L:\n    - A\n    - [a, b]\n    - Fn::ForEach::M:\n        - B\n        - [x, y]\n        - \"C${A}${B}\": !Equals [x, y]\nResources:\n  R:\n    Type: AWS::SNS::Topic\n";
        assert_eq!(
            lint(nested),
            [
                "9:11:9:22:W8001:Condition Cax not used",
                "9:11:9:22:W8001:Condition Cay not used",
                "9:11:9:22:W8001:Condition Cbx not used",
                "9:11:9:22:W8001:Condition Cby not used"
            ]
        );
    }

    #[test]
    fn a_condition_named_by_an_output_is_used() {
        let body = conditions("[a, b]", "C${Id}", "") + "Outputs:\n  O:\n    Value: x\n    Condition: Ca\n";
        assert_eq!(lint(&body), ["6:7:6:15:W8001:Condition Cb not used"]);
    }

    #[test]
    fn the_good_fixture_with_four_unused_conditions() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/templates/good/parameters/used_transform_language_extension.json")).unwrap();
        let t = load(&text).ok().flatten().unwrap();
        let got: Vec<String> = crate::rules::run(&t).iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect();
        assert_eq!(
            got,
            ["IsParamAEnabled", "IsParamBEnabled", "IsParamCEnabled", "IsParamDEnabled"].map(|n| format!("44:17:44:46:W8001:Condition {n} not used"))
        );
    }

    #[test]
    fn errors_are_e0001_at_the_offending_node() {
        let l = |c: &str| lint(&format!("Resources:\n  Fn::ForEach::L:\n    - Id\n    - {c}\n    - \"B${{Id}}\": {{Type: \"AWS::SNS::Topic\"}}\n"));
        assert_eq!(l("[]"), ["5:7:5:9:E0001:Error transforming template: Fn::ForEach could not be resolved"]);
        assert_eq!(l("{a: b}"), ["5:7:5:13:E0001:Error transforming template: Unsupported value {'a': 'b'}"]);
        assert_eq!(l("[a, null]"), ["1:1:1:1:E0001:Error transforming template: Unsupported value None"]);
        // cfn-lint 1.64 expands an empty string and numbers (`if value is not None`, `str()` of a number)
        assert!(l("[a, \"\"]").is_empty());
        assert!(l("[1, 2]").is_empty());
        assert_eq!(lint("Resources:\n  Fn::ForEach::L:\n    - Id\n    - [a, b]\n"), ["3:3:3:17:E0001:Error transforming template: Fn::ForEach values must be a list of 3 elements"]);
        assert_eq!(lint("Resources:\n  Fn::ForEach::L: foo\n"), ["3:3:3:17:E0001:Error transforming template: Fn::ForEach values must be a list of 3 elements"]);
        let dup = "Resources:\n  Fn::ForEach::L:\n    - Id\n    - [a, b]\n    - \"B\": {Type: \"AWS::SNS::Topic\"}\n";
        assert_eq!(lint(dup), ["6:7:6:10:E0001:Error transforming template: Duplicate B while doing transformation"]);
        let dup2 = "Resources:\n  Fn::ForEach::L:\n    - Id\n    - [a]\n    - \"B${Id}\": {Type: \"AWS::SNS::Topic\"}\n  Fn::ForEach::M:\n    - Id\n    - [a]\n    - \"B${Id}\": {Type: \"AWS::SNS::Topic\"}\n";
        assert_eq!(lint(dup2), ["10:7:10:15:E0001:Error transforming template: Duplicate Ba while doing transformation"]);
    }

    #[test]
    fn collections_that_are_not_lists_are_errors() {
        let av = "Parameters:\n  P:\n    Type: String\n    AllowedValues: [m, n]\n";
        assert_eq!(lint(&conditions("!Ref P", "C${Id}", av)), ["9:7:9:13:E0001:Error transforming template: Fn::ForEach collection must return a list"]);
        let num = "Parameters:\n  P:\n    Type: Number\n    Default: 5\n";
        assert_eq!(lint(&conditions("!Ref P", "C${Id}", num)), ["9:7:9:13:E0001:Error transforming template: Fn::ForEach collection must return a list"]);
    }

    #[test]
    fn sub_text_without_variables_becomes_a_string_and_bad_shapes_fail() {
        let sub = |v: &str| lint(&format!("Resources:\n  R:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: {v}\n"));
        assert!(sub("{Fn::Sub: abc}").is_empty());
        assert_eq!(sub("{Fn::Sub: [1, {}]}"), ["1:1:1:2:E0001:Error transforming template: a bytes-like object is required, not 'int'"]);
        assert_eq!(sub("{Fn::Sub: [{Ref: x}, {}]}"), ["1:1:1:2:E0001:Error transforming template: a bytes-like object is required, not 'dict_node'"]);
        assert_eq!(sub("{Fn::FindInMap: foo}"), ["1:1:1:2:E0001:Error transforming template: 'str_node' object does not support item assignment"]);
        assert_eq!(sub("{Fn::FindInMap: 5}"), ["1:1:1:2:E0001:Error transforming template: 'int' object is not iterable"]);
    }

    #[test]
    fn the_output_of_a_loop_must_be_a_mapping() {
        let body = "Resources:\n  Fn::ForEach::L:\n    - Id\n    - [a]\n    - {Fn::Sub: abc}\n";
        assert_eq!(lint(body), ["1:1:1:2:E0001:Error transforming template: 'str_node' object has no attribute 'items'"]);
        let five = "Resources:\n  Fn::ForEach::L:\n    - Id\n    - [a]\n    - 5\n";
        assert_eq!(lint(five), ["1:1:1:1:E0001:Error transforming template: Output must be a dict"]);
    }

    #[test]
    fn find_in_map_collections_resolve_like_cfn_lint() {
        let maps = "Mappings:\n  Mp:\n    k1:\n      kk: [a, b, c]\n      sc: v1\n  Acc:\n    '111':\n      Names: [n1, n2]\n    '222':\n      Names: [n3]\n  Reg:\n    us-east-1:\n      V: [r1]\n    eu-west-1:\n      V: [r2, r3]\n";
        let names = |coll: &str| lint(&conditions(coll, "C${Id}", maps)).into_iter().map(|l| l.rsplit(' ').nth(2).unwrap().to_string()).collect::<Vec<_>>();
        // the region is us-east-1 in cfn-lint's default run
        assert_eq!(names("!FindInMap [Reg, !Ref 'AWS::Region', V]"), ["Cr1"]);
        // a Ref that cannot be resolved falls back to the entry with the longest list holding the key, and learns the account id
        assert_eq!(names("!FindInMap [Reg, !Ref 'AWS::AccountId', V]"), ["Cr2", "Cr3"]);
        assert_eq!(names("!FindInMap [Acc, !Ref Zzz, Names]"), ["Cn1", "Cn2"]);
        assert_eq!(names("!FindInMap [Acc, '111', !Ref Zzz]"), ["Cn1", "Cn2"]);
        assert_eq!(names("!FindInMap [!Ref Zzz, !Ref Yyy, Names]"), ["Cn1", "Cn2"]);
        assert_eq!(names("!FindInMap [Mp, !Ref Zzz, kk, {DefaultValue: [q]}]"), ["Ca", "Cb", "Cc"]);
        // a mapping name that does not exist is found by the key it holds
        assert_eq!(names("!FindInMap [Nope, k1, kk]"), ["Ca", "Cb", "Cc"]);
        assert_eq!(
            lint(&conditions("!FindInMap [Mp, !Ref Zzz, sc]", "C${Id}", maps)),
            ["20:7:20:36:E0001:Error transforming template: Fn::ForEach collection must return a list"]
        );
    }

    #[test]
    fn short_tag_errors_have_no_position_but_long_ones_do() {
        let l = |c: &str| lint(&conditions(c, "C${Id}", ""));
        assert_eq!(l("!FindInMap [Mp, k1]"), ["1:1:1:1:E0001:Error transforming template: Fn::FindInMap requires a list of 3 or 4 values"]);
        assert_eq!(l("!FindInMap foo"), ["1:1:1:1:E0001:Error transforming template: Fn::FindInMap should be a list"]);
        assert_eq!(l("{Fn::If: [a, b]}").len(), 1);
    }

    #[test]
    fn conditions_come_from_the_expanded_template_and_fn_if_from_the_original() {
        // a resource that names `Ca` uses it; the `Fn::If` inside the loop names "C${Id}" literally and uses nothing
        let body = "Conditions:\n  Fn::ForEach::L:\n    - Id\n    - [a, b]\n    - \"C${Id}\": !Equals [x, y]\nResources:\n  Fn::ForEach::R:\n    - Id\n    - [a, b]\n    - \"R${Id}\":\n        Type: AWS::SNS::Topic\n        Condition: Ca\n        Properties:\n          TopicName: !If [\"C${Id}\", x, y]\n";
        assert_eq!(lint(body), ["6:7:6:15:W8001:Condition Cb not used"]);
        // a Fn::Sub condition name is expanded, so both are used
        let sub = "Conditions:\n  Ca: !Equals [x, y]\n  Cb: !Equals [x, y]\nOutputs:\n  Fn::ForEach::O:\n    - Id\n    - [a, b]\n    - \"O${Id}\":\n        Value: x\n        Condition: {Fn::Sub: \"C${Id}\"}\n";
        assert!(lint(sub).is_empty());
    }

    /// cfn-lint 1.61.0 on the mutant /tmp/an isolated user-home/mut2/lo/011963.json: `Fn::ToJsonString` without the language
    /// extensions fails the SAM `Api` event, so `anyOf` reports E3017 and every branch's own errors (E1031 itself is
    /// not reported by cfn-rs yet).
    #[test]
    fn tojsonstring_without_the_transform_fails_a_sam_event() {
        let text = "{\"AWSTemplateFormatVersion\": \"2010-09-09\", \"Transform\": [\"UnsupportedTransform\", \"AWS::Serverless-2016-10-31\"], \"Globals\": {\"Function\": {\"Timeout\": 3, \"Runtime\": \"nodejs22.x\", \"Environment\": {\"Variables\": {\"VARIABLE\": \"VALUE\"}}}}, \"Resources\": {\"Function\": {\"Type\": \"AWS::Serverless::Function\", \"Properties\": {\"CodeUri\": \"src/\", \"Handler\": \"index.handler\", \"Events\": {\"API\": {\"Type\": \"Api\", \"Properties\": {\"Path\": {\"Fn::ToJsonString\": 1}, \"Method\": \"GET\"}}}}}}}";
        let t = crate::load::load(text).ok().flatten().unwrap();
        let mut got: Vec<String> = crate::rules::run(&t)
            .iter()
            .filter(|f| crate::rules::IMPLEMENTED.contains(&f.rule))
            .map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
            .collect();
        let mut want: Vec<&str> = include_str!("../tests/sam47/011963.out").lines().collect();
        got.sort();
        want.sort();
        assert_eq!(got, want);
    }
}
