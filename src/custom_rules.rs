//! `-z/--custom-rules` (E9001...): cfn-lint's `rules/custom/__init__.py` (`make_rule`, the line reader) and `Operators.py`,
//! for the properties of a resource of one type. A rule is `TYPE PROPERTY.CHAIN OPERATOR VALUE [WARN|ERROR "message"]`; its
//! id is the line number + 9000, level `E` unless `WARN`. Where the original resolves `Fn::If`, `Ref` and the like through
//! `cfn.check_value` this stays silent, as it does for what the original would crash on.
use crate::load::{Node, Pos, py_repr, py_str};
use crate::pyre::Regex;

enum Exp {
    Str(String),
    /// `str()` of a JSON value that is not a string (`10`, `True`).
    Other(String),
    List(Vec<String>),
}

enum Op {
    Equals,
    NotEquals,
    Regex,
    In,
    NotIn,
    Cmp(&'static str),
    Defined(bool),
    Invalid(String),
}

struct Rule {
    id: String,
    rtype: String,
    chain: Vec<String>,
    op: Op,
    exp: Exp,
    msg: Option<String>,
}

pub struct Hit {
    pub rule: String,
    pub message: String,
    pub start: Pos,
    pub end: Pos,
}

/// `process_sets`: `[a, "b"]` becomes its items, each stripped of spaces and quotes.
fn process_sets(raw: &str) -> Exp {
    let r = raw.trim();
    if r.chars().count() > 1 && r.starts_with('[') && r.ends_with(']') {
        return Exp::List(r[1..r.len() - 1].split(',').map(|x| x.trim().trim_matches(['"', '\'']).to_string()).collect());
    }
    Exp::Str(r.to_string())
}

/// cfn-lint 1.64 `_LEVEL.search`: `WARN` or `ERROR` as a word of its own after whitespace, then nothing or whitespace and
/// the message. The byte where the match starts, the level and the message.
fn level_match(tail: &str) -> Option<(usize, char, String)> {
    let cs: Vec<(usize, char)> = tail.char_indices().collect();
    let mut i = 0;
    while i < cs.len() {
        if !cs[i].1.is_whitespace() {
            i += 1;
            continue;
        }
        let start = cs[i].0;
        while i < cs.len() && cs[i].1.is_whitespace() {
            i += 1;
        }
        let at = cs.get(i).map_or(tail.len(), |c| c.0);
        for (word, level) in [("WARN", 'W'), ("ERROR", 'E')] {
            if let Some(rest) = tail[at..].strip_prefix(word)
                && (rest.is_empty() || rest.starts_with(char::is_whitespace))
            {
                return Some((start, level, rest.trim().trim_matches('"').to_string()));
            }
        }
    }
    None
}

/// `get_value`: `json.loads` of the text, else the text itself.
fn get_value(raw: &str) -> Exp {
    let r = raw.trim();
    match r {
        "true" => return Exp::Other("True".into()),
        "false" => return Exp::Other("False".into()),
        "null" => return Exp::Other("None".into()),
        _ => {}
    }
    if r.parse::<i128>().is_ok() || (r.parse::<f64>().is_ok() && r.bytes().all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b)) && r.bytes().next().is_some_and(|b| b.is_ascii_digit() || b == b'-')) {
        return Exp::Other(r.to_string());
    }
    if r.len() >= 2 && r.starts_with('"') && r.ends_with('"') && !r[1..r.len() - 1].contains(['"', '\\']) {
        return Exp::Str(r[1..r.len() - 1].to_string());
    }
    Exp::Str(r.to_string())
}

fn parse(text: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let line = line.trim_end();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let id = i + 1 + 9000;
        let parts: Vec<&str> = line.splitn(4, ' ').collect();
        if parts.len() != 4 {
            continue; // the original dies on an unbound name
        }
        let (mut level, mut msg) = ('E', None);
        let tail = parts[3];
        let sets = matches!(parts[2], "IN" | "NOT_IN");
        let mut exp = match level_match(tail) {
            Some((start, l, m)) => {
                level = l;
                msg = Some(m);
                if sets { process_sets(&tail[..start]) } else { Exp::Str(tail[..start].to_string()) }
            }
            None if sets => process_sets(tail),
            None => get_value(tail),
        };
        if let Exp::Str(s) = &exp {
            exp = Exp::Str(s.trim().trim_matches('"').to_string());
        }
        let rid = format!("{level}{id}");
        let op = match parts[2] {
            "EQUALS" | "==" => Op::Equals,
            "NOT_EQUALS" | "!=" => Op::NotEquals,
            "REGEX_MATCH" => Op::Regex,
            "IN" => Op::In,
            "NOT_IN" => Op::NotIn,
            ">" => Op::Cmp(">"),
            ">=" => Op::Cmp(">="),
            "<" => Op::Cmp("<"),
            "<=" => Op::Cmp("<="),
            "IS" => match &exp {
                Exp::Str(s) if s == "DEFINED" => Op::Defined(true),
                Exp::Str(s) if s == "NOT_DEFINED" => Op::Defined(false),
                Exp::Str(s) => {
                    rules.push(Rule { id: format!("E{id}"), rtype: String::new(), chain: Vec::new(), op: Op::Invalid(format!("IS {s}")), exp: Exp::Str(String::new()), msg: None });
                    continue;
                }
                _ => continue,
            },
            other => {
                rules.push(Rule { id: format!("E{id}"), rtype: String::new(), chain: Vec::new(), op: Op::Invalid(other.to_string()), exp: Exp::Str(String::new()), msg: None });
                continue;
            }
        };
        rules.push(Rule { id: rid, rtype: parts[0].to_string(), chain: parts[1].split('.').map(String::from).collect(), op, exp, msg });
    }
    rules
}

#[derive(Clone)]
enum Seg {
    Key(String),
    Idx(usize),
}

fn path_repr(p: &[Seg]) -> String {
    format!("[{}]", p.iter().map(|s| match s { Seg::Key(k) => py_repr(k), Seg::Idx(i) => i.to_string() }).collect::<Vec<_>>().join(", "))
}

/// Where a path ends in the template: the key (or list item) of the deepest element that exists.
fn locate(root: &Node, path: &[Seg]) -> (Pos, Pos) {
    let (mut at, mut n) = ((root.start, root.end), root);
    for s in path {
        match s {
            Seg::Key(k) => match n.entry(k) {
                // a short-form tag (`!Ref x`) is a key that is not written: the position stays on the property
                Some((kn, _)) if kn.start.line != kn.end.line || kn.end.col - kn.start.col != k.chars().count() => break,
                Some((kn, v)) => {
                    at = (kn.start, kn.end);
                    n = v;
                }
                None => break,
            },
            Seg::Idx(i) => match n.items().get(*i) {
                Some(v) if n.is_seq() => {
                    at = (v.start, v.end);
                    n = v;
                }
                _ => break,
            },
        }
    }
    at
}

const FUNCTIONS: [&str; 13] = ["Fn::Base64", "Fn::GetAtt", "Fn::GetAZs", "Fn::ImportValue", "Fn::Join", "Fn::Split", "Fn::FindInMap", "Fn::Select", "Fn::Sub", "Ref", "Fn::If", "Fn::Cidr", "Fn::Length"];

/// A value of the template that the plain operators compare: its text for `str()`.
fn text(n: &Node) -> String {
    n.as_str().map(String::from).unwrap_or_else(|| py_str(n))
}

fn is_int(s: &str) -> Option<i128> {
    let t = s.trim();
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    let ok = !digits.is_empty() && !digits.starts_with('_') && !digits.ends_with('_') && !digits.contains("__") && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    if !ok {
        return None;
    }
    t.replace('_', "").parse().ok()
}

/// `cfn.get_values`: what a key holds as (path below the object, value); `None` when absent; `Err` when it needs `Fn::If`.
type Values<'a> = Option<Vec<(Vec<Seg>, &'a Node)>>;

fn values<'a>(obj: &'a Node, key: &str) -> Result<Values<'a>, ()> {
    let Some(v) = obj.get(key).filter(|v| !is_null(v)) else { return Ok(None) };
    let single = |n: &Node| n.is_map() && n.entries().len() == 1;
    let fname = |n: &'a Node| n.entries()[0].0.as_str().map(String::from).unwrap_or_default();
    if v.is_seq() {
        let mut out = Vec::new();
        for (i, item) in v.items().iter().enumerate() {
            if single(item) && fname(item) == "Fn::If" {
                return Err(());
            }
            if single(item) && fname(item) == "Ref" && item.entries()[0].1.as_str() == Some("AWS::NoValue") {
                continue;
            }
            out.push((vec![Seg::Idx(i)], item));
        }
        return Ok(Some(out));
    }
    if single(v) {
        if fname(v) == "Fn::If" {
            return Err(());
        }
        if fname(v) == "Ref" && v.entries()[0].1.as_str() == Some("AWS::NoValue") {
            return Ok(Some(Vec::new()));
        }
    }
    Ok(Some(vec![(Vec::new(), v)]))
}

fn is_null(n: &Node) -> bool {
    matches!(&n.kind, crate::load::Kind::Scalar { value, plain } if *plain && matches!(value.to_ascii_lowercase().as_str(), "" | "~" | "null"))
}

/// The function a one-key map is (`Ref`, `Fn::Sub`...), if it is one.
fn function(n: &Node) -> Option<String> {
    (n.is_map() && n.entries().len() == 1).then(|| n.entries()[0].0.as_str().map(String::from)).flatten().filter(|k| FUNCTIONS.contains(&k.as_str()))
}

struct Ctx<'a> {
    rule: &'a Rule,
    out: Vec<(Vec<Seg>, String)>,
    bail: bool,
}

impl Ctx<'_> {
    fn fail(&mut self, path: &[Seg], default: &str) {
        // `self.error_message or default`: a rule ending in `ERROR`/`WARN` with nothing after it has the message ""
        let m = self.rule.msg.clone().filter(|m| !m.is_empty()).unwrap_or_else(|| default.to_string());
        self.out.push((path.to_vec(), m));
    }

    /// `rule_func` of an operator on a value.
    fn apply(&mut self, n: &Node, path: &[Seg]) {
        let (exp, op) = (&self.rule.exp, &self.rule.op);
        let value = text(n);
        let expected = match exp {
            Exp::Str(s) | Exp::Other(s) => s.clone(),
            Exp::List(l) => format!("[{}]", l.iter().map(|x| py_repr(x)).collect::<Vec<_>>().join(", ")),
        };
        let norm = |s: &str| s.trim().to_lowercase();
        match op {
            Op::Equals if norm(&value) != norm(&expected) => self.fail(path, "Must equal check failed"),
            Op::NotEquals if norm(&value) == norm(&expected) => self.fail(path, "Must not equal check failed"),
            Op::Regex => {
                if let Exp::Str(p) = exp
                    && let Ok(re) = Regex::new(&format!("\\A(?:{})", p.trim()))
                    && !re.search(value.trim())
                {
                    self.fail(path, "Regex does not match");
                }
            }
            Op::In | Op::NotIn => {
                let inside = match exp {
                    Exp::List(l) => Some(n.as_str().is_some_and(|s| l.iter().any(|x| x == s))),
                    Exp::Str(s) => n.as_str().map(|v| s.contains(v)),
                    Exp::Other(_) => None,
                };
                match (inside, matches!(op, Op::In)) {
                    (Some(false), true) => self.fail(path, "In set check failed"),
                    (Some(true), false) => self.fail(path, "Not in set check failed"),
                    _ => {}
                }
            }
            Op::Cmp(c) => {
                let (greater, label) = if matches!(*c, ">" | ">=") { (true, "Greater than check failed") } else { (false, "Lesser than check failed") };
                match (is_int(&value), is_int(&expected)) {
                    (Some(a), Some(b)) => {
                        let bad = match *c {
                            ">" => a <= b,
                            ">=" => a < b,
                            "<" => a >= b,
                            _ => a > b,
                        };
                        if bad {
                            self.fail(path, label);
                        }
                    }
                    _ => {
                        let _ = greater;
                        self.fail(path, "Given values are not numeric");
                    }
                }
            }
            _ => {}
        }
    }

    /// `cfn.check_value(obj, chain[0], path, ...)` with this rule's callbacks.
    fn walk(&mut self, obj: &Node, chain: &[String], path: &[Seg]) {
        let defined = matches!(self.rule.op, Op::Defined(_));
        let want_defined = matches!(self.rule.op, Op::Defined(true));
        let Some((key, rest)) = chain.split_first() else { return };
        let mut here = path.to_vec();
        here.push(Seg::Key(key.clone()));
        let vals = match values(obj, key) {
            Err(()) => {
                self.bail = true;
                return;
            }
            Ok(v) => v,
        };
        let Some(vals) = vals else {
            if defined && want_defined {
                self.out.push((here.clone(), self.rule.msg.clone().filter(|m| !m.is_empty()).unwrap_or_else(|| format!("{} must be defined", path_repr(&here)))));
            }
            return;
        };
        for (child, v) in vals {
            let mut p = here.clone();
            p.extend(child);
            if let Some(f) = function(v) {
                // `Ref`, `GetAtt`...: only the defined / not defined rules look at them
                if defined {
                    p.push(Seg::Key(f));
                    self.defined_at(&v.entries()[0].1, rest, &p, want_defined);
                }
                continue;
            }
            if defined {
                self.defined_at(v, rest, &p, want_defined);
            } else if rest.is_empty() {
                self.apply(v, &p);
            } else if v.is_map() {
                self.walk(v, rest, &p);
            }
        }
    }

    /// `_check_value_defined` / `_check_value_not_defined`.
    fn defined_at(&mut self, v: &Node, rest: &[String], p: &[Seg], want_defined: bool) {
        if want_defined {
            if !rest.is_empty() && v.is_map() {
                self.walk(v, rest, p);
            } else if !rest.is_empty() {
                self.bail = self.bail || function(v).is_some();
            }
        } else if rest.is_empty() {
            let m = self.rule.msg.clone().filter(|m| !m.is_empty()).unwrap_or_else(|| format!("{} must not be defined", path_repr(p)));
            self.out.push((p.to_vec(), m));
        } else if v.is_map() {
            self.walk(v, rest, p);
        }
    }
}

/// Every match of the rules in `rules_text` on the template.
pub fn run(t: &Node, rules_text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let Some(resources) = t.get("Resources").filter(|r| r.is_map()) else { return hits };
    for rule in parse(rules_text) {
        if let Op::Invalid(op) = &rule.op {
            let ops = "EQUALS, NOT_EQUALS, REGEX_MATCH, ==, !=, IN, NOT_IN, >, <, >=, <=, IS DEFINED, IS NOT_DEFINED";
            hits.push(Hit { rule: rule.id.clone(), message: format!("\"{op}\" not in supported operators: [{ops}]"), start: t.start, end: t.end });
            continue;
        }
        for (name, res) in resources.entries() {
            let (Some(name), true) = (name.as_str(), res.get("Type").and_then(Node::as_str) == Some(rule.rtype.as_str())) else { continue };
            let Some(props) = res.get("Properties").filter(|p| p.is_map()) else { continue };
            let mut cx = Ctx { rule: &rule, out: Vec::new(), bail: false };
            cx.walk(props, &rule.chain, &[Seg::Key("Resources".into()), Seg::Key(name.into()), Seg::Key("Properties".into())]);
            if cx.bail {
                continue;
            }
            for (path, message) in cx.out {
                let (start, end) = locate(t, &path);
                hits.push(Hit { rule: rule.id.clone(), message, start, end });
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_read_like_make_rule() {
        let r = parse("# c\n\nAWS::SQS::Queue A == 1\nAWS::SQS::Queue B IN [a,b] WARN \"m\"\nAWS::SQS::Queue C FOO 1\nshort line");
        assert_eq!(r.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["E9003", "W9004", "E9005"]);
        assert!(matches!(&r[1].exp, Exp::List(l) if l == &["a", "b"]));
        assert_eq!(r[1].msg.as_deref(), Some("m"));
    }

    #[test]
    fn python_int() {
        assert_eq!(is_int(" +1_0 "), Some(10));
        assert_eq!(is_int("1__0"), None);
        assert_eq!(is_int("x"), None);
    }
}
