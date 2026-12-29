//! Template loader: YAML (and JSON, which the YAML parser also reads) into a tree that keeps line and column of every node.
//!
//! The parser is a Rust port of libyaml, the library cfn-lint itself parses with, so positions and syntax-error
//! messages are the same by construction. CloudFormation short tags are rewritten the way cfn-lint does it:
//! `!Ref x` -> `{"Ref": x}`, `!Sub x` -> `{"Fn::Sub": x}`.
use crate::libyaml::{ErrorKind, EventData, MappingStyle, Mark, Parser, ScalarStyle, SequenceStyle};
use std::cell::RefCell;
use std::collections::HashMap;

/// 1-indexed line and column, as cfn-lint reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Scalar { value: String, plain: bool },
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: Kind,
    pub start: Pos,
    pub end: Pos,
}

impl Node {
    /// The value as a string, if YAML 1.1 (which cfn-lint follows) would load it as one.
    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar { value, plain } if !*plain || !is_yaml11_non_string(value) => Some(value),
            _ => None,
        }
    }

    pub fn entries(&self) -> &[(Node, Node)] {
        match &self.kind {
            Kind::Map(m) => m,
            _ => &[],
        }
    }

    pub fn items(&self) -> &[Node] {
        match &self.kind {
            Kind::Seq(s) => s,
            _ => &[],
        }
    }

    pub fn is_map(&self) -> bool {
        matches!(self.kind, Kind::Map(_))
    }

    pub fn is_seq(&self) -> bool {
        matches!(self.kind, Kind::Seq(_))
    }

    /// Mapping lookup. The last duplicate wins, like a Python dict.
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries().iter().rev().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }

    /// Mapping lookup that also returns the key node (for its position).
    pub fn entry(&self, key: &str) -> Option<&(Node, Node)> {
        self.entries().iter().rev().find(|(k, _)| k.as_str() == Some(key))
    }

    /// A scalar as Python would compare it: strings and non-strings never collide (`"123"` is not `123`).
    pub fn py_key(&self) -> Option<String> {
        match (&self.kind, self.as_str()) {
            (Kind::Scalar { .. }, Some(text)) => Some(format!("s:{text}")),
            (Kind::Scalar { .. }, None) => Some(format!("v:{}", py_str(self))),
            _ => None,
        }
    }

    /// Every value stored under `key`, at any depth (cfn-lint's `search_deep_keys`).
    pub fn deep<'a>(&'a self, key: &str, out: &mut Vec<&'a Node>) {
        for (k, v) in self.entries() {
            if k.as_str() == Some(key) {
                out.push(v);
            }
            v.deep(key, out);
        }
        for v in self.items() {
            v.deep(key, out);
        }
    }
}

/// A template that cannot be loaded: cfn-lint reports these as E0000 and runs no other rule.
#[derive(Clone, Debug)]
pub struct Problem {
    pub start: Pos,
    pub end: Pos,
    pub message: String,
}

fn problem(start: Pos, width: usize, message: String) -> Vec<Problem> {
    vec![Problem { start, end: Pos { line: start.line, col: start.col + width }, message }]
}

/// cfn-lint rejects a template that grows past this many nodes once YAML aliases are expanded.
const MAX_EXPANDED_NODES: u64 = 250_000;

/// Python's `str.isprintable()` of a character: not a control, format or private-use one, nor a space other than ` `.
/// shortcut: code points Unicode has not assigned count as printable, until a template brings one up.
fn printable(c: char) -> bool {
    !(c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{e000}'..='\u{f8ff}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}'..='\u{e007f}' | '\u{f0000}'..))
}

/// `str()` of a `Mark` in PyYAML's errors.
fn marked(at: &Pos) -> String {
    format!("\n  in \"<unicode string>\", line {}, column {}", at.line, at.col)
}

/// An error PyYAML raises past its parser: cfn-lint reports `str()` of it on the first character.
fn yaml_error(message: String) -> Vec<Problem> {
    problem(Pos { line: 1, col: 1 }, 0, format!("Template could not be parsed: {message}"))
}

/// Python's `repr()` of a string, which cfn-lint puts in its messages.
pub fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            '\r' => out.push_str("\\r"),
            c if !printable(c) => out.push_str(&match u32::from(c) {
                n @ ..0x100 => format!("\\x{n:02x}"),
                n @ ..0x1_0000 => format!("\\u{n:04x}"),
                n => format!("\\U{n:08x}"),
            }),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python's `str()` of a loaded value: what cfn-lint prints when it puts a dict or a list in a message.
pub fn py_str(n: &Node) -> String {
    match &n.kind {
        Kind::Map(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", py_str(k), py_str(v))).collect::<Vec<_>>().join(", ")),
        Kind::Seq(s) => format!("[{}]", s.iter().map(py_str).collect::<Vec<_>>().join(", ")),
        Kind::Scalar { value, .. } => match (n.as_str(), value.to_ascii_lowercase().as_str()) {
            (Some(text), _) => py_repr(text),
            (None, "" | "~" | "null") => "None".into(),
            (None, "true" | "yes" | "on") => "True".into(),
            (None, "false" | "no" | "off") => "False".into(),
            (None, _) => value.clone(),
        },
    }
}

/// Plain scalars that YAML 1.1 resolves to null, bool, int or float instead of a string.
fn is_yaml11_non_string(v: &str) -> bool {
    // PyYAML's resolver: `y` and `n` alone stay strings, unlike the YAML 1.1 text. Most scalars are settled by their
    // first character: a number starts with a digit, a sign or a dot, and a word of the list has at most five letters.
    let Some(&first) = v.as_bytes().first() else { return true };
    if first.is_ascii_digit() || matches!(first, b'+' | b'-' | b'.') {
        // the one reader of numbers (`08` and `1e3` are strings, `1:30` is not); a date answers as a string here
        return matches!(crate::schema::scalar(v, true), crate::schema::Py::Int(_) | crate::schema::Py::BigInt(_) | crate::schema::Py::Float(_));
    }
    const WORDS: [&str; 8] = ["~", "null", "true", "false", "yes", "no", "on", "off"];
    v.len() <= 5 && WORDS.iter().any(|w| w.eq_ignore_ascii_case(v)) && (v.bytes().all(|b| !b.is_ascii_uppercase()) || v.bytes().all(|b| !b.is_ascii_lowercase()) || is_capitalized(v))
}

fn is_capitalized(v: &str) -> bool {
    let mut c = v.chars();
    c.next().is_some_and(|f| f.is_ascii_uppercase()) && c.all(|x| x.is_ascii_lowercase())
}

fn pos(m: &Mark) -> Pos {
    Pos { line: m.line as usize + 1, col: m.column as usize + 1 }
}

/// What the decoded tree cannot tell, recorded while the last template given to [`load`] was read (cfn-lint keeps
/// the same on the template it decodes): every YAML alias `*name` with its own span (W1101), and the span of every
/// mapping that used a merge key `<<` (W1100). A copied alias keeps the spans of the anchored node, as in cfn-lint.
#[derive(Default)]
pub struct Marks {
    pub aliases: Vec<(String, Pos, Pos)>,
    pub merges: Vec<(Pos, Pos)>,
}

thread_local! {
    static MARKS: RefCell<Marks> = RefCell::new(Marks::default());
}

/// Reads the [`Marks`] of the template last loaded by [`load`] on this thread.
pub fn marks<R>(f: impl FnOnce(&Marks) -> R) -> R {
    MARKS.with(|m| f(&m.borrow()))
}

/// The YAML node kind PyYAML names in a merge error, seeing through a short-form tag (`!Ref x` is a scalar).
fn yaml_kind(n: &Node) -> &'static str {
    let inner = match n.entries() {
        [(k, v)] if k.start == n.start && k.end == n.end && v.start == n.start && v.end == n.end => v,
        _ => n,
    };
    match &inner.kind {
        Kind::Scalar { .. } => "scalar",
        // `!GetAtt a.b` became the list of its parts, all at the scalar's span
        Kind::Seq(s) if !std::ptr::eq(inner, n) && !s.is_empty() && s.iter().all(|x| x.start == inner.start && x.end == inner.end) => "scalar",
        Kind::Seq(_) => "sequence",
        Kind::Map(_) => "mapping",
    }
}

struct Loader {
    marks: Marks,
    events: std::vec::IntoIter<crate::libyaml::Event>,
    /// Anchored nodes with their expanded size (nodes counted the way cfn-lint's alias guard counts them).
    anchors: HashMap<String, (Node, u64)>,
    /// Where each anchor of the document starts.
    anchor_at: HashMap<String, Pos>,
    /// Value nodes of the template so far, aliases expanded. Mapping keys are not counted, as in cfn-lint.
    total: u64,
    too_big: bool,
}

type Loaded = Result<Node, Vec<Problem>>;

impl Loader {
    fn next(&mut self) -> Result<crate::libyaml::Event, Vec<Problem>> {
        self.events.next().ok_or_else(|| problem(Pos { line: 1, col: 1 }, 1, "unexpected end of document".into()))
    }

    fn count(&mut self, counted: bool, nodes: u64) {
        if counted {
            self.total += nodes;
            if self.total > MAX_EXPANDED_NODES {
                self.too_big = true;
            }
        }
    }

    /// Builds one node. `counted` is false for mapping keys, which the alias guard does not count.
    fn node(&mut self, ev: crate::libyaml::Event, counted: bool) -> Loaded {
        let (start, end) = (pos(&ev.start_mark), pos(&ev.end_mark));
        let before = self.total;
        self.count(counted && !matches!(ev.data, EventData::Alias { .. }), 1);
        let (mut node, anchor, tag) = match ev.data {
            EventData::Scalar { anchor, tag, value, style, .. } => {
                let read = tag.as_deref().and_then(|t| typed(t, &value)).and_then(Result::ok);
                let plain = read.is_some() || matches!(style, ScalarStyle::Plain) && tag.is_none();
                let value = read.unwrap_or(value);
                (Node { kind: Kind::Scalar { value, plain }, start, end }, anchor, tag)
            }
            EventData::SequenceStart { anchor, tag, .. } => {
                let mut items = Vec::new();
                let close = loop {
                    let e = self.next()?;
                    if matches!(e.data, EventData::SequenceEnd) {
                        break pos(&e.end_mark);
                    }
                    items.push(self.node(e, counted)?);
                };
                (Node { kind: Kind::Seq(items), start, end: close }, anchor, tag)
            }
            EventData::MappingStart { anchor, tag, style, .. } => {
                // a single-pair mapping in a flow sequence (`[a: b]`) starts on a zero-width KEY token; PyYAML ends it
                // where the next token (`,` or `]`) starts, libyaml-safer where that token ends
                let pair = matches!(style, crate::libyaml::MappingStyle::Flow) && start == end;
                let mut entries: Vec<(Node, Node)> = Vec::new();
                let mut duplicates: Vec<Problem> = Vec::new();
                // PyYAML's flatten_mapping: entries of `<<` values (a mapping or a list of them, the later ones
                // first) go before the mapping's own; such a mapping has no duplicate check and the last value wins
                let mut merged: Vec<(Node, Node)> = Vec::new();
                let mut merging = false;
                let close = loop {
                    let e = self.next()?;
                    if matches!(e.data, EventData::MappingEnd) {
                        break pos(if pair { &e.start_mark } else { &e.end_mark });
                    }
                    let key = self.node(e, false)?;
                    let e = self.next()?;
                    let value = self.node(e, counted)?;
                    if matches!(&key.kind, Kind::Scalar { value: raw, plain: true } if raw == "<<") {
                        merging = true;
                        let found = |what: &str, at: &Node| {
                            let message = format!(
                                "Template could not be parsed: while constructing a mapping\n  in \"<unicode string>\", line {}, column {}\n{what}, but found {}\n  in \"<unicode string>\", line {}, column {}",
                                start.line, start.col, yaml_kind(at), at.start.line, at.start.col
                            );
                            problem(Pos { line: 1, col: 1 }, 0, message)
                        };
                        match yaml_kind(&value) {
                            "mapping" => merged.extend(value.entries().iter().cloned()),
                            "sequence" => {
                                let mut parts = Vec::new();
                                for item in value.items() {
                                    if yaml_kind(item) != "mapping" {
                                        return Err(found("expected a mapping for merging", item));
                                    }
                                    parts.push(item.entries());
                                }
                                merged.extend(parts.into_iter().rev().flatten().cloned());
                            }
                            _ => return Err(found("expected a mapping or list of mappings for merging", &value)),
                        }
                        continue;
                    }
                    if let Kind::Scalar { value: raw, plain: true } = &key.kind
                        && matches!(raw.as_str(), "" | "~" | "null" | "Null" | "NULL")
                    {
                        let message = format!("Null key {} not supported (line {})", py_repr(raw), key.start.line);
                        return Err(problem(key.start, raw.chars().count(), message));
                    }
                    if let Some(first) = entries.iter().map(|(k, _)| k).find(|k| same_key(k, &key)) {
                        // the first duplicate's message reads `key_dup.start_mark`: a key that is not a string has none
                        // (a mapping with keys `1` and `true`)
                        if duplicates.is_empty() && !py_str_key(first) {
                            let ty = crate::rules_solo::type_name(first);
                            return Err(problem(Pos { line: 1, col: 1 }, 0, format!("Template could not be parsed: '{ty}' object has no attribute 'start_mark'")));
                        }
                        let text = key_text(&key);
                        let both = if duplicates.is_empty() { vec![first, &key] } else { vec![&key] };
                        for k in both {
                            let message = format!("Duplicate found {} (line {})", py_repr(&text), k.start.line);
                            duplicates.extend(problem(k.start, text.chars().count(), message));
                        }
                    }
                    let width = key.entries().len() + key.items().len();
                    if key.is_map() || key.is_seq() {
                        let message = format!("Unhashable type \"{}\" (line {})", py_str(&key), key.start.line);
                        return Err(problem(key.start, width, message));
                    }
                    entries.push((key, value));
                };
                if merging {
                    self.marks.merges.push((start, close));
                    let mut flat: Vec<(Node, Node)> = Vec::with_capacity(merged.len() + entries.len());
                    for (k, v) in merged.into_iter().chain(entries) {
                        match flat.iter_mut().find(|(x, _)| same_key(x, &k)) {
                            Some(slot) => slot.1 = v,
                            None => flat.push((k, v)),
                        }
                    }
                    entries = flat;
                } else if !duplicates.is_empty() {
                    return Err(duplicates);
                }
                (Node { kind: Kind::Map(entries), start, end: close }, anchor, tag)
            }
            EventData::Alias { anchor } => {
                // An alias is the same object in cfn-lint. Here it would be a copy, so it is only copied while the
                // template still fits: past the limit the template is rejected anyway and nothing reads the copy.
                let Some((node, size)) = self.anchors.get(&anchor) else {
                    // the anchor exists (`document` checked), so the alias sits inside the node it names
                    return Err(yaml_error(format!("found unconstructable recursive node{}", marked(self.anchor_at.get(&anchor).unwrap_or(&start)))));
                };
                if counted && (self.too_big || self.total + size > MAX_EXPANDED_NODES) {
                    self.too_big = true;
                    return Ok(Node { kind: Kind::Seq(Vec::new()), start, end });
                }
                let (node, size) = (node.clone(), *size);
                self.marks.aliases.push((anchor, start, end));
                self.count(counted, size);
                return Ok(node);
            }
            other => return Err(problem(start, 1, format!("unexpected event {other:?}"))),
        };
        if let Some(tag) = tag {
            let (wrapped, extra) = short_form(&tag, node);
            node = wrapped;
            self.count(counted, extra);
        }
        if let Some(name) = anchor {
            self.anchors.insert(name, (node.clone(), (self.total - before).max(1)));
        }
        Ok(node)
    }
}

fn key_text(k: &Node) -> String {
    match &k.kind {
        Kind::Scalar { value, .. } => value.clone(),
        _ => String::new(),
    }
}

fn py_str_key(k: &Node) -> bool {
    matches!(crate::schema::py(k), crate::schema::Py::Str(_))
}

/// A number or boolean key as a Python number (`True == 1`, `1 == 1.0`).
fn py_key_num(k: &Node) -> Option<f64> {
    match crate::schema::py(k) {
        crate::schema::Py::Bool(b) => Some(f64::from(u8::from(b))),
        crate::schema::Py::Int(i) => Some(i as f64),
        crate::schema::Py::Float(f) => Some(f),
        _ => None,
    }
}

/// Two mapping keys that a Python dict would treat as the same key.
fn same_key(a: &Node, b: &Node) -> bool {
    match (&a.kind, &b.kind) {
        // a number, boolean or date key compares by value (`1 == True == 1.0`)
        (Kind::Scalar { .. }, Kind::Scalar { .. }) if !py_str_key(a) || !py_str_key(b) => match (py_key_num(a), py_key_num(b)) {
            (Some(x), Some(y)) => x == y,
            (None, None) => !py_str_key(a) && !py_str_key(b) && crate::rules_solo::type_name(a) == crate::rules_solo::type_name(b) && crate::schema::equal(&crate::schema::py(a), &crate::schema::py(b)),
            _ => false,
        },
        (Kind::Scalar { value: x, .. }, Kind::Scalar { value: y, .. }) => x == y && a.as_str().is_some() == b.as_str().is_some(),
        _ => false,
    }
}

/// `!Ref`, `!Condition` and `!Anything` become one-key mappings, exactly as cfn-lint's YAML loader builds them.
/// Also returns how many nodes the rewrite added, for the alias guard.
fn short_form(tag: &str, value: Node) -> (Node, u64) {
    let Some(suffix) = tag.strip_prefix('!').filter(|s| !s.is_empty() && !s.starts_with('!')) else { return (value, 0) };
    let name = if suffix == "Ref" || suffix == "Condition" { suffix.to_string() } else { format!("Fn::{suffix}") };
    let (start, end) = (value.start, value.end);
    let mut extra = 1; // the wrapping mapping
    let value = match (&value.kind, name.as_str()) {
        (Kind::Scalar { value: s, .. }, "Fn::GetAtt") => {
            let parts: Vec<Node> = s.splitn(2, '.').map(|p| Node { kind: Kind::Scalar { value: p.to_string(), plain: false }, start, end }).collect();
            extra += parts.len() as u64; // the list, and its items in place of the one scalar
            Node { kind: Kind::Seq(parts), start, end }
        }
        (Kind::Scalar { value: s, .. }, _) => Node { kind: Kind::Scalar { value: s.clone(), plain: false }, start, end },
        _ => value,
    };
    let key = Node { kind: Kind::Scalar { value: name, plain: false }, start, end };
    (Node { kind: Kind::Map(vec![(key, value)]), start, end }, extra)
}

/// The first document of `text`. `Ok(None)` is an empty file; `Err` is what cfn-lint reports as E0000.
pub fn load(text: &str) -> Result<Option<Node>, Vec<Problem>> {
    let top = Pos { line: 1, col: 1 };
    let (root, marks) = parse(text);
    MARKS.with(|m| *m.borrow_mut() = marks);
    match root? {
        // `---` alone, `null`: the same as an empty file
        Some(root) if matches!(crate::schema::py(&root), crate::schema::Py::None) => Ok(None),
        Some(root) if !root.is_map() => Err(problem(top, 1, "Template needs to be an object.".into())),
        root => Ok(root),
    }
}

/// [`load`] without the check that the document is a mapping (E3043 reads nested templates that may be anything).
pub fn load_root(text: &str) -> Result<Option<Node>, Vec<Problem>> {
    parse(text).0
}

fn parse(text: &str) -> (Result<Option<Node>, Vec<Problem>>, Marks) {
    let mut l = Loader { marks: Marks::default(), events: Vec::new().into_iter(), anchors: HashMap::new(), anchor_at: HashMap::new(), total: 0, too_big: false };
    let mut root = l.document(text);
    if let Err(problems) = &mut root
        && let [p] = problems.as_mut_slice()
        && p.message == "found unknown escape character"
        && let Some(json) = crate::json_error::find(text)
    {
        *p = json;
    }
    // PyYAML builds a `datetime` for every plain scalar its timestamp resolver matches; an impossible date (month 18)
    // raises while the document is constructed, so cfn-lint reports E0000 and nothing else (seen in a Gemma template)
    if let Ok(Some(r)) = &root
        && let Some(e) = bad_timestamp(r)
    {
        root = Err(problem(Pos { line: 1, col: 1 }, 0, format!("Template could not be parsed: {e}")));
    }
    (root, l.marks)
}

/// Whether cfn-lint's YAML constructor (`cfn_yaml.NodeConstructor`, Python 3.13, recursion limit 1000) runs out of
/// frames on these events. Python frames counted with `sys.setprofile` on cfn-lint 1.61.0 (09/12) and calibrated on
/// the thresholds it really hits (3 to 6 outer mappings, chains of 241-505, ten kinds of leaves, 200 random mixes):
/// a level costs 2 for a plain mapping (`construct_object`, `construct_yaml_map`), 4 for a plain sequence
/// (`construct_object`, `construct_yaml_seq`, its generator, `construct_sequence`), 3 for a tagged sequence
/// (`multi_constructor`, `construct_sequence`) and 4 for a tagged mapping (`SafeConstructor` then `BaseConstructor`
/// `construct_mapping`); a node then reaches 17 more for a string, 16 for a number, bool, null, timestamp or tagged
/// scalar, 16 for an empty plain sequence, 18 for an empty plain mapping, 15 / 17 for an empty tagged sequence /
/// mapping, 13 for an alias. Past 1000 the load fails.
fn python_recursion(events: &[crate::libyaml::Event]) -> Option<usize> {
    const LIMIT: usize = 1000;
    // (frames of the level, has a child, plain sequence / plain mapping / tagged)
    let mut stack: Vec<(usize, bool, u8)> = Vec::new();
    let mut frames = 0usize;
    let leaf = |stack: &mut Vec<(usize, bool, u8)>, frames: usize, cost: usize| {
        if let Some(top) = stack.last_mut() {
            top.1 = true;
        }
        frames + cost > LIMIT
    };
    for (i, e) in events.iter().enumerate() {
        match &e.data {
            EventData::SequenceStart { tag, .. } | EventData::MappingStart { tag, .. } => {
                if let Some(top) = stack.last_mut() {
                    top.1 = true;
                }
                let seq = matches!(e.data, EventData::SequenceStart { .. });
                let (cost, kind) = match (tag.as_deref().is_some_and(|t| !t.starts_with("tag:yaml.org,2002:")), seq) {
                    (true, true) => (3, 2),
                    (true, false) => (4, 3),
                    (false, true) => (4, 0),
                    (false, false) => (2, 1),
                };
                stack.push((cost, false, kind));
                frames += cost;
            }
            EventData::SequenceEnd | EventData::MappingEnd => {
                let Some((cost, had, kind)) = stack.pop() else { continue };
                frames -= cost;
                if !had && frames + [16, 18, 15, 17][usize::from(kind)] > LIMIT {
                    return Some(i);
                }
            }
            EventData::Scalar { tag, value, style, .. } => {
                let cost = match tag.as_deref() {
                    Some("tag:yaml.org,2002:str") => 17,
                    Some(_) => 16,
                    None if matches!(style, ScalarStyle::Plain) && (is_yaml11_non_string(value) || timestamp_like(value)) => 16,
                    None => 17,
                };
                if leaf(&mut stack, frames, cost) {
                    return Some(i);
                }
            }
            EventData::Alias { .. } if leaf(&mut stack, frames, 13) => return Some(i),
            _ => {}
        }
    }
    None
}

/// The first node (document order, the order PyYAML constructs in) whose tag no constructor of cfn-lint's loader
/// takes: a `tag:yaml.org,2002:` tag outside `SafeConstructor`'s (`!!python/...`), or a verbatim one not starting
/// with `!`; `construct_undefined` raises, and cfn-lint reports `str()` of the `ConstructorError`.
fn undefined_tag(events: &[crate::libyaml::Event]) -> Option<(usize, String)> {
    const SAFE: [&str; 12] = ["null", "bool", "int", "float", "binary", "timestamp", "omap", "pairs", "set", "str", "seq", "map"];
    // open collections: `Some(true)` for a mapping whose next node is a key
    let mut open: Vec<Option<bool>> = Vec::new();
    events.iter().enumerate().find_map(|(i, e)| {
        if matches!(e.data, EventData::SequenceEnd | EventData::MappingEnd) {
            open.pop();
        }
        let key = open.last() == Some(&Some(true));
        if let Some(Some(k)) = open.last_mut()
            && matches!(e.data, EventData::Scalar { .. } | EventData::Alias { .. } | EventData::SequenceStart { .. } | EventData::MappingStart { .. })
        {
            *k = !*k;
        }
        match e.data {
            EventData::SequenceStart { .. } => open.push(None),
            EventData::MappingStart { .. } => open.push(Some(true)),
            _ => {}
        }
        let tag = match &e.data {
            // YAML 1.1 gives these two words a tag of their own, which only a mapping key may have
            EventData::Scalar { tag: None, value, style: ScalarStyle::Plain, .. } if !key && value == "=" => "tag:yaml.org,2002:value",
            EventData::Scalar { tag: None, value, style: ScalarStyle::Plain, .. } if !key && value == "<<" => "tag:yaml.org,2002:merge",
            EventData::Scalar { tag, .. } | EventData::SequenceStart { tag, .. } | EventData::MappingStart { tag, .. } => tag.as_deref()?,
            _ => return None,
        };
        let known = match tag.strip_prefix("tag:yaml.org,2002:") {
            Some(t) => SAFE.contains(&t),
            None => tag.starts_with('!'),
        };
        if let EventData::Scalar { tag: Some(tag), value, .. } = &e.data
            && let Some(Err(m)) = typed(tag, value)
        {
            return Some((i, format!("Template could not be parsed: {m}")));
        }
        (!known).then(|| {
            let at = pos(&e.start_mark);
            (i, format!("Template could not be parsed: could not determine a constructor for the tag {}\n  in \"<unicode string>\", line {}, column {}", py_repr(tag), at.line, at.col))
        })
    })
}

/// A value written under `!!int`, `!!float`, `!!bool`, `!!null` or `!!timestamp`, as `SafeConstructor` reads it: the plain
/// text that stands for the same value, or `str()` of what it raises. `None` for the other tags.
fn typed(tag: &str, value: &str) -> Option<Result<String, String>> {
    // `int(text, base)`: spaces around and a second sign are fine
    let int = |s: &str, base: u32| {
        let t = s.trim();
        let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
        let ok = !digits.is_empty() && digits.chars().all(|c| c.is_digit(base));
        let n = ok.then(|| i128::from_str_radix(digits, base).ok()).flatten().map(|n| if t.starts_with('-') { -n } else { n });
        n.ok_or_else(|| format!("invalid literal for int() with base {base}: {}", py_repr(s)))
    };
    let float = |s: &str| crate::schema::py_float_parse(s).ok_or_else(|| format!("could not convert string to float: {}", py_repr(s)));
    let v = value.replace('_', "");
    let negative = v.starts_with('-');
    let body = v.strip_prefix(['+', '-']).unwrap_or(&v);
    let empty = || Err("string index out of range".to_string());
    Some(match tag.strip_prefix("tag:yaml.org,2002:")? {
        "int" if body.is_empty() => empty(),
        "int" => {
            let n = match body.get(..2) {
                _ if body == "0" => Ok(0),
                Some("0b") => int(&body[2..], 2),
                Some("0x") => int(&body[2..], 16),
                _ if body.starts_with('0') => int(body, 8),
                _ if body.contains(':') => body.split(':').try_fold(0i128, |n, part| Ok(n.saturating_mul(60).saturating_add(int(part, 10)?))),
                _ => int(body, 10),
            };
            n.map(|n| if negative { -n } else { n }.to_string())
        }
        "float" if v.is_empty() => empty(),
        "float" => {
            let body = body.to_lowercase();
            let x = match body.as_str() {
                ".inf" => Ok(f64::INFINITY),
                ".nan" => Ok(f64::NAN),
                _ if body.contains(':') => body.split(':').try_fold(0.0, |x, part| Ok(x * 60.0 + float(part)?)),
                _ => float(&body),
            };
            x.map(|x| if negative { -x } else { x }).map(|x| match crate::schema::py_float(x) {
                s if s.ends_with("inf") || s == "nan" => s.replace("inf", ".inf").replace("nan", ".nan"),
                s if s.contains('.') => s,
                s => s.replacen('e', ".0e", 1),
            })
        }
        "bool" => match value.to_lowercase().as_str() {
            "yes" | "true" | "on" => Ok("true".into()),
            "no" | "false" | "off" => Ok("false".into()),
            other => Err(py_repr(other)),
        },
        "null" => Ok("null".into()),
        "timestamp" if matches!(crate::schema::scalar(value, true), crate::schema::Py::Date(..) | crate::schema::Py::DateTime(_)) => Ok(value.to_string()),
        "timestamp" if timestamp_error(value).is_none() => Err("'NoneType' object has no attribute 'groupdict'".into()),
        "timestamp" => Err(timestamp_error(value).unwrap_or_default()),
        _ => return None,
    })
}

/// Where libyaml's scanner stands when it takes the `:` after a block mapping's first key (spaces skipped).
fn colon_after(text: &str, end: &Mark) -> Option<Pos> {
    let row = usize::try_from(end.line).ok()?;
    let line = text.lines().nth(row)?;
    let col = usize::try_from(end.column).ok()?;
    let skip = line.chars().skip(col).take_while(|c| *c == ' ').count();
    (line.chars().nth(col + skip) == Some(':')).then_some(Pos { line: row + 1, col: col + skip + 1 })
}

/// PyYAML's implicit timestamp resolver (`yyyy-m-d`, with an optional time part).
fn timestamp_like(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 8 && b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && b[5].is_ascii_digit()
}

/// The `ValueError` of the first plain scalar (document order, key before value) that PyYAML resolves to a timestamp
/// but `datetime.date` / `datetime.datetime` refuses.
fn bad_timestamp(n: &Node) -> Option<String> {
    match &n.kind {
        Kind::Scalar { value, plain: true } => timestamp_error(value),
        Kind::Scalar { .. } => None,
        Kind::Seq(items) => items.iter().find_map(bad_timestamp),
        Kind::Map(m) => m.iter().find_map(|(k, v)| bad_timestamp(k).or_else(|| bad_timestamp(v))),
    }
}

/// PyYAML's timestamp resolver, then the range checks of `datetime` in its order (year, month, day, hour, minute, second).
fn timestamp_error(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    let num = |s: &[u8]| -> u32 { s.iter().fold(0u32, |a, d| a * 10 + u32::from(d - b'0')) };
    if b.len() < 8 || !digits(&b[..4]) || b[4] != b'-' {
        return None;
    }
    let year = num(&b[..4]);
    let rest = &b[5..];
    let m_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&m_len) || rest.get(m_len) != Some(&b'-') {
        return None;
    }
    let month = num(&rest[..m_len]);
    let rest = &rest[m_len + 1..];
    let d_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&d_len) {
        return None;
    }
    let day = num(&rest[..d_len]);
    let time = &rest[d_len..];
    let date_error = || {
        if year == 0 {
            Some("year 0 is out of range".to_string())
        } else if !(1..=12).contains(&month) {
            Some("month must be in 1..12".to_string())
        } else {
            let dim = match month {
                2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            (day == 0 || day > dim).then(|| "day is out of range for month".to_string())
        }
    };
    if time.is_empty() {
        // the date-only form needs exactly YYYY-MM-DD
        return (m_len == 2 && d_len == 2).then(date_error).flatten();
    }
    // [Tt] or [ \t]+, then H?H:MM:SS(.fraction)?, then an optional zone
    let t = if matches!(time[0], b'T' | b't') { &time[1..] } else {
        let k = time.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
        if k == 0 {
            return None;
        }
        &time[k..]
    };
    let h_len = t.iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&h_len) || t.get(h_len) != Some(&b':') || t.len() < h_len + 6 || !digits(&t[h_len + 1..h_len + 3]) || t[h_len + 3] != b':' || !digits(&t[h_len + 4..h_len + 6]) {
        return None;
    }
    let (hour, minute, second) = (num(&t[..h_len]), num(&t[h_len + 1..h_len + 3]), num(&t[h_len + 4..h_len + 6]));
    let mut z = &t[h_len + 6..];
    if z.first() == Some(&b'.') {
        z = &z[1 + z[1..].iter().take_while(|c| c.is_ascii_digit()).count()..];
    }
    let z = &z[z.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()..];
    let zone_ok = z.is_empty()
        || z == b"Z"
        || (matches!(z[0], b'+' | b'-') && {
            let r = &z[1..];
            let zh = r.iter().take_while(|c| c.is_ascii_digit()).count();
            (1..=2).contains(&zh) && (r.len() == zh || (r.len() == zh + 3 && r[zh] == b':' && digits(&r[zh + 1..])))
        });
    if !zone_ok {
        return None;
    }
    // `datetime.timezone(timedelta(hours, minutes))` is built before the datetime and refuses a day or more
    if matches!(z.first(), Some(b'+' | b'-')) {
        let r = &z[1..];
        let zh = r.iter().take_while(|c| c.is_ascii_digit()).count();
        let mins = i64::from(num(&r[..zh])) * 60 + if r.len() > zh { i64::from(num(&r[zh + 1..])) } else { 0 };
        if mins >= 24 * 60 {
            let secs = if z[0] == b'-' { -mins * 60 } else { mins * 60 };
            let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
            let fields: Vec<String> = [("days", days), ("seconds", rest)].iter().filter(|(_, v)| *v != 0).map(|(k, v)| format!("{k}={v}")).collect();
            return Some(format!("offset must be a timedelta strictly between -timedelta(hours=24) and timedelta(hours=24), not datetime.timedelta({}).", fields.join(", ")));
        }
    }
    date_error()
        .or_else(|| (hour > 23).then(|| "hour must be in 0..23".to_string()))
        .or_else(|| (minute > 59).then(|| "minute must be in 0..59".to_string()))
        .or_else(|| (second > 59).then(|| "second must be in 0..59".to_string()))
}

impl Loader {
fn document(&mut self, text: &str) -> Result<Option<Node>, Vec<Problem>> {
    // a block scalar on the last line with no line break after it is read as libyaml reads it: `src/libyaml` no longer
    // panics there (adding a line break instead moved the scalar's end to the next line)
    let mut input = text.as_bytes();
    let mut parser = Parser::new();
    parser.set_input_string(&mut input);
    let mut events = Vec::new();
    // libyaml 0.2.5's `MAX_NESTING_LEVEL` (the port lacks it): a parser error once 1000 collections are open with a
    // block one innermost (at its `-`, or at the `:` after a block mapping's first key), or 1001 with a flow one (at
    // its bracket); measured on cfn-lint 1.61.0 (tests/nesting)
    let mut depth = 0usize;
    let mut block_map_at: Option<Pos> = None;
    // PyYAML composes the first document event by event: a bad anchor or alias there comes before a later parser error
    let mut composed = false;
    for r in &mut parser {
        match r {
            Ok(e) => {
                if let Some(at) = block_map_at {
                    let at = match &e.data {
                        EventData::Scalar { .. } => colon_after(text, &e.end_mark).unwrap_or(at),
                        _ => at,
                    };
                    return Err(problem(at, 1, "exceeded maximum nesting depth".into()));
                }
                match &e.data {
                    _ if composed => {}
                    EventData::DocumentEnd { .. } => composed = true,
                    EventData::Alias { anchor } if !self.anchor_at.contains_key(anchor) => {
                        return Err(yaml_error(format!("found undefined alias{}", marked(&pos(&e.start_mark)))));
                    }
                    EventData::Scalar { anchor: Some(anchor), .. } | EventData::SequenceStart { anchor: Some(anchor), .. } | EventData::MappingStart { anchor: Some(anchor), .. } => {
                        let at = pos(&e.start_mark);
                        if let Some(first) = self.anchor_at.get(anchor) {
                            return Err(yaml_error(format!("found duplicate anchor; first occurrence{}\nsecond occurrence{}", marked(first), marked(&at))));
                        }
                        self.anchor_at.insert(anchor.clone(), at);
                    }
                    _ => {}
                }
                match &e.data {
                    EventData::SequenceStart { style, .. } => {
                        depth += 1;
                        if depth >= if *style == SequenceStyle::Flow { 1001 } else { 1000 } {
                            return Err(problem(pos(&e.start_mark), 1, "exceeded maximum nesting depth".into()));
                        }
                    }
                    EventData::MappingStart { style, .. } => {
                        depth += 1;
                        if *style == MappingStyle::Flow && depth >= 1001 {
                            return Err(problem(pos(&e.start_mark), 1, "exceeded maximum nesting depth".into()));
                        }
                        if *style != MappingStyle::Flow && depth >= 1000 {
                            block_map_at = Some(pos(&e.start_mark));
                        }
                    }
                    EventData::SequenceEnd | EventData::MappingEnd => depth = depth.saturating_sub(1),
                    _ => {}
                }
                events.push(e);
            }
            Err(e) if e.kind() == ErrorKind::Reader => {
                // the C reader's `ReaderError`: `str()` names the character and its byte offset
                let shown = e.to_string();
                let num = |key: &str| shown.split(key).nth(1).and_then(|r| r.split([',', ')']).next()).and_then(|n| n.trim().parse::<i64>().ok());
                let message = match (num("offset "), num("value ")) {
                    (Some(offset), Some(value)) => format!(
                        "Template could not be parsed: unacceptable character #x{value:04x}: {}\n  in \"<unicode string>\", position {offset}",
                        e.problem()
                    ),
                    _ => format!("Template could not be parsed: {}", e.problem()),
                };
                return Err(problem(Pos { line: 1, col: 1 }, 0, message));
            }
            Err(e) => {
                let at = e.problem_mark().map(|m| pos(&m)).unwrap_or(Pos { line: 1, col: 1 });
                return Err(problem(at, 1, e.problem().to_string()));
            }
        }
    }
    if let Some(at) = block_map_at {
        return Err(problem(at, 1, "exceeded maximum nesting depth".into()));
    }
    // construction runs in document order: the first of a tag no constructor takes and the frame limit wins
    let undefined = undefined_tag(&events);
    let deep = python_recursion(&events);
    match (undefined, deep) {
        (Some((i, m)), d) if d.is_none_or(|d| i <= d) => return Err(problem(Pos { line: 1, col: 1 }, 0, m)),
        (_, Some(_)) => return Err(problem(Pos { line: 1, col: 1 }, 0, "Template could not be parsed: maximum recursion depth exceeded".into())),
        _ => {}
    }
    let l = self;
    l.events = events.into_iter();
    let root = loop {
        match l.next() {
            Ok(e) if matches!(e.data, EventData::StreamStart { .. } | EventData::DocumentStart { .. }) => {}
            Ok(e) if matches!(e.data, EventData::StreamEnd | EventData::DocumentEnd { .. }) => return Ok(None),
            Ok(e) => break l.node(e, true)?,
            Err(_) => return Ok(None),
        }
    };
    let top = Pos { line: 1, col: 1 };
    // PyYAML loads exactly one document; a second one is an error, as in cfn-lint.
    if let Some(second) = l.events.find(|e| matches!(e.data, EventData::DocumentStart { .. })) {
        let at = pos(&second.start_mark);
        let message = format!(
            "Template could not be parsed: expected a single document in the stream\n  in \"<unicode string>\", line {}, column {}\nbut found another document\n  in \"<unicode string>\", line {}, column {}",
            root.start.line, root.start.col, at.line, at.col
        );
        return Err(problem(top, 0, message));
    }
    if l.too_big {
        let message = format!(
            "Template resolves to more than {MAX_EXPANDED_NODES} nodes once YAML aliases are expanded; this is not supported and may indicate YAML alias amplification"
        );
        return Err(problem(top, 0, message));
    }
    Ok(Some(root))
}
}
