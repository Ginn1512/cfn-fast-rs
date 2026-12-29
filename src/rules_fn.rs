//! Template-level rules about functions and conditions that need no resource schema: W7001 (mapping not used), E2015
//! (parameter Default against its constraints), E1029 (`${...}` outside Fn::Sub) and the condition rules E8001, E8003,
//! E8004, E8005, E8006 (cfn-lint runs the last five through its schema engine; the Conditions section is small and
//! closed, so it is walked here directly).
use crate::load::{Node, Pos};
use crate::pyre::Regex;
use crate::rules::Finding;
use crate::schema::{Py, Seg, equal, key_position, py};
use std::borrow::Cow;

/// Rules ported but still off by default (see `rules::unproven`). W7001, E2015, E1029, E8001 and E8003-E8006 are proven
/// (0 extra on the four checks, cfn-lint 1.61.0) and live in `rules::IMPLEMENTED`.
pub const UNPROVEN: [&str; 0] = [];

const PSEUDOPARAMS: [&str; 8] = ["AWS::NoValue", "AWS::AccountId", "AWS::Partition", "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix", "AWS::NotificationARNs"];

/// `enum` after `unbool`: True and False only equal themselves.
fn equal_unbool(a: &Py, b: &Py) -> bool {
    match (a, b) {
        (Py::Bool(x), Py::Bool(y)) => x == y,
        (Py::Bool(_), _) | (_, Py::Bool(_)) => false,
        _ => equal(a, b),
    }
}

fn truthy(p: &Py) -> bool {
    match p {
        Py::None => false,
        Py::Bool(b) => *b,
        Py::Int(i) => *i != 0,
        Py::Float(f) => *f != 0.0,
        Py::Str(s) => !s.is_empty(),
        Py::List(l) => !l.is_empty(),
        Py::Dict(d) => !d.is_empty(),
        _ => true,
    }
}

fn at(rule: &'static str, key: &Node, message: String) -> Finding {
    Finding { path: None, parent: None, rule, message, start: key.start, end: key.end }
}

/// W7001: a mapping that no Fn::FindInMap names. `pre` is the template as written (cfn-lint's `transform_pre`).
pub fn w7001(pre: &Node, t: &Node, out: &mut Vec<Finding>) {
    let Some(section) = t.entry("Mappings") else { return };
    let m = &section.1;
    if m.is_map() && m.entries().len() == 1 && m.entries()[0].0.as_str() == Some("Fn::Transform") {
        return;
    }
    // a Mappings that is not a mapping makes cfn-lint raise; so does an empty Fn::FindInMap list
    if !truthy(&py(m)) || !m.is_map() {
        return;
    }
    let mut used: Vec<String> = Vec::new();
    let mut trees = Vec::new();
    pre.deep("Fn::FindInMap", &mut trees);
    for v in trees {
        if v.is_seq() {
            let Some(first) = v.items().first() else { return };
            if first.is_map() {
                return; // a function as the mapping name: too many variations
            }
            used.extend(first.py_key());
        } else {
            used.extend(v.py_key());
        }
    }
    for (id, name, key, orig) in crate::rules::named(section) {
        if !used.contains(&id) {
            out.push(at("W7001", key, format!("Mapping '{name}' is defined but not used")).with_path(vec!["Mappings".into(), crate::rules::seg_key(orig)]));
        }
    }
}

const LIST_TYPES: [&str; 24] = [
    "CommaDelimitedList",
    "List<AWS::EC2::AvailabilityZone::Name>",
    "List<AWS::EC2::Image::Id>",
    "List<AWS::EC2::Instance::Id>",
    "List<AWS::EC2::SecurityGroup::GroupName>",
    "List<AWS::EC2::SecurityGroup::Id>",
    "List<AWS::EC2::Subnet::Id>",
    "List<AWS::EC2::VPC::Id>",
    "List<AWS::EC2::Volume::Id>",
    "List<AWS::Route53::HostedZone::Id>",
    "List<Number>",
    "List<String>",
    "AWS::SSM::Parameter::Value<CommaDelimitedList>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::AvailabilityZone::Name>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::Image::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::Instance::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::SecurityGroup::GroupName>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::SecurityGroup::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::Subnet::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::VPC::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::EC2::Volume::Id>>",
    "AWS::SSM::Parameter::Value<List<AWS::Route53::HostedZone::Id>>",
    "AWS::SSM::Parameter::Value<List<Number>>",
    "AWS::SSM::Parameter::Value<List<String>>",
];

/// `_to_parameter_string`: booleans become `true`/`false`, anything else its Python `str()`.
fn param_string(p: &Py) -> String {
    match p {
        Py::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        other => other.str(),
    }
}

/// A finite `decimal.Decimal`: sign, significant digits (no leading or trailing zero; empty for zero) and the power of
/// ten of the last digit. Ordered as numbers.
#[derive(PartialEq, Eq, Debug)]
struct Dec {
    neg: bool,
    digits: String,
    exp: i128,
}

impl Dec {
    /// `Decimal(text)` for a finite number (`None`: not a number, or infinite / NaN).
    fn parse(text: &str) -> Option<Dec> {
        let t = text.trim();
        let (neg, t) = match t.as_bytes().first() {
            Some(b'-') => (true, &t[1..]),
            Some(b'+') => (false, &t[1..]),
            _ => (false, t),
        };
        let (mant, exp) = match t.find(['e', 'E']) {
            Some(i) => (&t[..i], Some(&t[i + 1..])),
            None => (t, None),
        };
        // digits with single underscores between them (PEP 515)
        let group = |s: &str| -> Option<String> {
            if s.is_empty() {
                return Some(String::new());
            }
            if s.starts_with('_') || s.ends_with('_') || s.contains("__") || !s.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
                return None;
            }
            Some(s.replace('_', ""))
        };
        let (int, frac) = match mant.split_once('.') {
            Some((a, b)) => (group(a)?, group(b)?),
            None => (group(mant)?, String::new()),
        };
        if int.is_empty() && frac.is_empty() {
            return None;
        }
        let mut e: i128 = match exp {
            None => 0,
            Some(x) => {
                let (en, x) = match x.as_bytes().first() {
                    Some(b'-') => (true, &x[1..]),
                    Some(b'+') => (false, &x[1..]),
                    _ => (false, x),
                };
                let d = group(x).filter(|d| !d.is_empty())?;
                // an exponent past i128 (beyond any real template) is left undecided rather than cut short
                let v: i128 = d.trim_start_matches('0').parse().or_else(|_| if d.trim_start_matches('0').is_empty() { Ok(0) } else { Err(()) }).ok()?;
                if en { -v } else { v }
            }
        };
        e = e.checked_sub(frac.len() as i128)?;
        let mut digits = format!("{int}{frac}").trim_start_matches('0').to_string();
        while digits.ends_with('0') {
            digits.pop();
            e = e.checked_add(1)?;
        }
        Some(Dec { neg: neg && !digits.is_empty(), digits, exp: e })
    }

    fn magnitude(&self, other: &Dec) -> std::cmp::Ordering {
        let (a, b) = (self.exp.saturating_add(self.digits.len() as i128), other.exp.saturating_add(other.digits.len() as i128));
        if self.digits.is_empty() || other.digits.is_empty() {
            return self.digits.len().min(1).cmp(&other.digits.len().min(1));
        }
        a.cmp(&b).then_with(|| {
            let n = self.digits.len().max(other.digits.len());
            format!("{:0<n$}", self.digits).cmp(&format!("{:0<n$}", other.digits))
        })
    }
}

impl PartialOrd for Dec {
    fn partial_cmp(&self, other: &Dec) -> Option<std::cmp::Ordering> {
        Some(match (self.neg, other.neg) {
            (false, true) => std::cmp::Ordering::Greater,
            (true, false) => std::cmp::Ordering::Less,
            (false, false) => self.magnitude(other),
            (true, true) => other.magnitude(self),
        })
    }
}

/// cfn-lint 1.64 `_to_number`: a number or a numeric string as a `Decimal`; booleans and anything else `None`.
fn to_number(p: &Py) -> Option<Dec> {
    match p {
        Py::Int(_) | Py::BigInt(_) | Py::Float(_) => Dec::parse(&p.str()),
        Py::Str(s) if !s.trim().is_empty() => Dec::parse(s),
        _ => None,
    }
}

/// `_to_length`: a MinLength/MaxLength bound, quoted or not, that is a whole number.
fn to_length(p: &Py) -> Option<i128> {
    let d = to_number(p)?;
    if d.exp < 0 {
        return None;
    }
    if d.digits.is_empty() {
        return Some(0);
    }
    if d.exp.saturating_add(d.digits.len() as i128) > 30 {
        return Some(if d.neg { i128::MIN } else { i128::MAX });
    }
    let v: i128 = format!("{}{}", d.digits, "0".repeat(d.exp as usize)).parse().ok()?;
    Some(if d.neg { -v } else { v })
}

/// Python's `re.match` (anchored at the start). `None` when the pattern is not valid or not supported: cfn-lint then
/// logs it and reports nothing.
fn re_match(pattern: &str, text: &str) -> Option<bool> {
    Regex::new(&format!("\\A(?:{pattern})")).ok().map(|r| r.search(text))
}

/// `Default.match_default_value` for one value; `Some(messages)` or `None` when cfn-lint would raise.
fn default_matches(p: &Node, default: &Py, in_list: bool) -> Option<Vec<&'static str>> {
    let mut found = Vec::new();
    let get = |k: &str| p.get(k).map(py);
    if let Some(pattern) = get("AllowedPattern").filter(truthy) {
        let Py::Str(pattern) = pattern else { return None };
        if re_match(&pattern, &param_string(default)) == Some(false) {
            found.push("Default should be allowed by AllowedPattern");
        }
    }
    // cfn-lint 1.64 `_to_number`: numbers compared as CloudFormation reads them (a quoted "5", a float)
    let _ = in_list;
    if let Some(min) = get("MinValue")
        && !matches!(min, Py::None)
        && let (Some(d), Some(m)) = (to_number(default), to_number(&min))
        && d < m
    {
        found.push("Default should be equal to or higher than MinValue");
    }
    if let Some(max) = get("MaxValue")
        && !matches!(max, Py::None)
        && let (Some(d), Some(m)) = (to_number(default), to_number(&max))
        && d > m
    {
        found.push("Default should be less than or equal to MaxValue");
    }
    if let Some(allowed) = get("AllowedValues").filter(truthy) {
        let list: Vec<String> = match &allowed {
            Py::List(l) => l.iter().map(param_string).collect(),
            Py::Str(s) => s.chars().map(String::from).collect(),
            Py::Dict(d) => d.iter().map(|(k, _)| param_string(k)).collect(),
            _ => return None,
        };
        if !list.contains(&param_string(default)) {
            found.push("Default should be a value within AllowedValues");
        }
    }
    let len = param_string(default).chars().count() as i128;
    if let Some(min) = get("MinLength")
        && to_length(&min).is_some_and(|m| len < m)
    {
        found.push("Default should have a length above or equal to MinLength");
    }
    if let Some(max) = get("MaxLength")
        && to_length(&max).is_some_and(|m| len > m)
    {
        found.push("Default should have a length below or equal to MaxLength");
    }
    Some(found)
}

/// E2015: a parameter Default that its own AllowedPattern, MinValue, MaxValue, AllowedValues, MinLength or MaxLength refuses.
pub fn e2015(t: &Node, out: &mut Vec<Finding>) {
    let Some(params) = t.get("Parameters").filter(|p| p.is_map()) else { return };
    // A raise anywhere drops every match of the rule (cfn-lint prints E0002 instead): collect first, keep only at the end.
    let mut kept = Vec::new();
    for (pname, p) in params.entries() {
        if !p.is_map() || p.get("Type").and_then(Node::as_str).is_none() {
            continue;
        }
        let Some((key, default_node)) = p.entry("Default") else { continue };
        let default = py(default_node);
        if matches!(default, Py::None) {
            continue;
        }
        let is_list = p.get("Type").and_then(Node::as_str).is_some_and(|ty| LIST_TYPES.contains(&ty));
        let mut cdl: Vec<&'static str> = Vec::new();
        if is_list {
            for piece in param_string(&default).split(',') {
                let Some(m) = default_matches(p, &Py::Str(Cow::Owned(piece.trim().to_string())), true) else { return };
                cdl.extend(m);
            }
        }
        if cdl.is_empty() && is_list {
            continue;
        }
        let Some(whole) = default_matches(p, &default, false) else { return };
        if !whole.is_empty() {
            for m in whole.into_iter().chain(cdl) {
                kept.push(at("E2015", key, m.to_string()).with_path(vec!["Parameters".into(), crate::rules::seg_key(pname), "Default".into()]));
            }
        }
    }
    out.extend(kept);
}

// ---------------------------------------------------------------------------------------------------------------------
// Conditions (E8001 and the functions E8003 Equals, E8004 And, E8005 Not, E8006 Or)
// ---------------------------------------------------------------------------------------------------------------------

struct Walk<'t> {
    names: Vec<Py<'t>>,
    dynamic: (Regex, Regex),
    template: &'t Node,
    /// What the walk reports, in the order cfn-lint's validator yields it: the structure errors of the condition
    /// functions and those of the functions inside `Fn::Equals` interleave (lot 207 lo/002800).
    found: Vec<Finding>,
}

const CONDITION_FUNCTIONS: [&str; 5] = ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition"];

fn function_rule(name: &str) -> &'static str {
    match name {
        "Fn::Equals" => "E8003",
        "Fn::And" => "E8004",
        "Fn::Not" => "E8005",
        "Fn::Or" => "E8006",
        _ => "E8007",
    }
}

pub fn condition_function(n: &Node) -> Option<(&str, &(Node, Node))> {
    let e = n.entries();
    if e.len() != 1 {
        return None;
    }
    let name = e[0].0.as_str().filter(|_| matches!(py(&e[0].0), Py::Str(_)))?;
    CONDITION_FUNCTIONS.contains(&name).then_some((name, &e[0]))
}

/// A `Fn::Transform` where `Conditions` allows it (not inside `Fn::And`, `Fn::Or`, `Fn::Not` or `Fn::Equals`, whose
/// schemas have their own functions): the macro writes the value, nothing is checked.
fn transform(n: &Node, path: &[Seg]) -> bool {
    matches!(n.entries(), [(k, _)] if k.as_str() == Some("Fn::Transform")) && !path.iter().any(|p| ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals"].iter().any(|f| p.is(f)))
}

/// `type: boolean` with `strict_types` off: a boolean or one of the strings CloudFormation reads as one.
fn boolean_like(n: &Node) -> bool {
    matches!(py(n), Py::Bool(_)) || matches!(py(n), Py::Str(s) if matches!(s.as_ref(), "true" | "True" | "TRUE" | "false" | "False" | "FALSE"))
}

/// `type: string` with `strict_types` off: any scalar but null.
fn string_like(n: &Node) -> bool {
    !n.is_map() && !n.is_seq() && !matches!(py(n), Py::None)
}

impl<'t> Walk<'t> {
    /// `leaf`: the value the last path step points at (its own position, which a re-ordered list would not give by
    /// index). cfn-lint keeps one of equal matches.
    fn err(&mut self, rule: &'static str, message: String, path: &[Seg<'t>], leaf: Option<&'t Node>) {
        let (start, end) = position(path, leaf);
        if !self.found.iter().any(|f| f.rule == rule && f.message == message && f.start == start && f.end == end) {
            let path = path.iter().map(crate::rules_schema::path_seg).collect();
            self.found.push(Finding { path: Some(path), parent: None, rule, message, start, end });
        }
    }

    /// A string that cfn-lint hands to another keyword (a dynamic reference, a pseudo parameter) is not type checked.
    fn handed_off(&self, n: &Node, path: &[Seg]) -> bool {
        n.as_str().is_some_and(|s| self.dynamic.0.search(s) || self.dynamic.1.search(s) || (PSEUDOPARAMS.contains(&s) && !path.iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str() == Some("Ref")))))
    }

    /// A value that must be a condition: a boolean or one of the five functions.
    fn slot(&mut self, n: &'t Node, path: &mut Vec<Seg<'t>>, owner: Option<&'static str>) {
        if self.handed_off(n, path) || transform(n, path) {
            return;
        }
        if let Some((name, entry)) = condition_function(n) {
            self.function(name, entry, path, owner);
        } else if !boolean_like(n) {
            self.err(owner.unwrap_or("E8001"), format!("{} is not of type 'boolean'", py(n).repr()), path, Some(n));
        } else if let Some(rule) = owner {
            // 1.64: an operand is a condition, not a constant; the outermost function words the message
            let name = match rule {
                "E8004" => "Fn::And",
                "E8005" => "Fn::Not",
                _ => "Fn::Or",
            };
            self.err(rule, format!("{} is not a valid {name} operand; operands must be a condition or a condition function", py(n).repr()), path, Some(n));
        }
    }

    fn function(&mut self, name: &str, entry: &'t (Node, Node), path: &mut Vec<Seg<'t>>, owner: Option<&'static str>) {
        let rule = owner.unwrap_or(function_rule(name));
        path.push(Seg::Key(entry));
        let v = &entry.1;
        let (max, min) = match name {
            "Fn::Not" => (1, 1),
            "Fn::And" | "Fn::Or" => (10, 2),
            "Fn::Equals" => (2, 2),
            _ => (0, 0),
        };
        if name == "Condition" {
            self.condition(v, path);
        } else if v.is_seq() {
            let items = v.items();
            for (i, item) in items.iter().enumerate() {
                path.push(Seg::Index(i));
                if name == "Fn::Equals" {
                    crate::fn_schema::equals_item(self.template, item, path, false, rule, &mut self.found);
                    if !self.handed_off(item, path) && condition_function_of_string(item).is_none() && !string_like(item) {
                        self.err(rule, format!("{} is not of type 'string'", py(item).repr()), path, Some(item));
                    }
                } else {
                    self.slot(item, path, Some(rule));
                }
                path.pop();
            }
            if items.len() > max {
                self.err(rule, format!("expected maximum item count: {max}, found: {}", items.len()), path, None);
            }
            if items.len() < min {
                self.err(rule, format!("expected minimum item count: {min}, found: {}", items.len()), path, None);
            }
        } else if !self.handed_off(v, path) {
            // cfn-lint's filter hands a dynamic reference or a raw pseudo parameter to its own keyword: no type check.
            self.err(rule, format!("{} is not of type 'array'", py(v).repr()), path, None);
        }
        path.pop();
    }

    fn condition(&mut self, v: &'t Node, path: &mut Vec<Seg<'t>>) {
        // cfn-lint 1.63 `Condition.validate` stamps its errors with E8007 before the enclosing Fn::And/Or/Not or the
        // Conditions section rule can rewrite them (1.61 reported them as E8004/E8005/E8006/E8001), those of a condition
        // function written where the name goes too
        let rule = "E8007";
        if let Some((name, entry)) = condition_function(v) {
            let before = self.found.len();
            self.function(name, entry, path, Some(rule));
            for f in self.found[before..].iter_mut().filter(|f| f.parent.is_none()) {
                f.rule = rule;
            }
            return;
        }
        if self.handed_off(v, path) || transform(v, path) {
            return;
        }
        let p = py(v);
        let zero_or_one = matches!(p, Py::Bool(_) | Py::Int(0 | 1)) || matches!(p, Py::Float(f) if f == 0.0 || f == 1.0);
        let hit = self.names.iter().any(|n| if zero_or_one { equal_unbool(&p, n) } else { equal(&p, n) });
        if !hit {
            self.err(rule, format!("{} is not one of {}", p.repr(), Py::List(self.names.clone()).repr()), path, None);
        }
        if !string_like(v) {
            self.err(rule, format!("{} is not of type 'string'", p.repr()), path, None);
        }
    }
}

/// Where cfn-lint's `get_location_yaml` puts a path: the last step's own position (a list item is located by the
/// node itself, so that a re-ordered list keeps its positions), else the nearest key above that has one.
fn position(path: &[Seg], leaf: Option<&Node>) -> (Pos, Pos) {
    let own = match (path.last(), leaf) {
        (Some(Seg::Key(entry)), _) => key_position(entry),
        (Some(Seg::Index(_)), Some(n)) if !matches!(n.kind, crate::load::Kind::Scalar { .. }) || matches!(py(n), Py::Str(_)) => (n.start != Pos::default()).then_some((n.start, n.end)),
        _ => None,
    };
    own.or_else(|| path.iter().rev().skip(1).find_map(|s| if let Seg::Key(entry) = s { key_position(entry) } else { None })).unwrap_or((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 }))
}

/// `_equals.py`'s `_sorted(b, a) < 0`: whether `list.sort` puts `b` before `a`. The comparison says "before" for two
/// equal texts (`"0"` and 0) and for two functions of the same name but `Ref`: sorting those again swaps them back.
fn sorts_before(b: &Node, a: &Node) -> bool {
    use crate::schema::{Inst, is_function};
    if b.is_map() && a.is_map() {
        return match (is_function(&Inst::of(b)), is_function(&Inst::of(a))) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(("Ref", x)), Some(("Ref", y))) if x.as_str().is_some() && y.as_str().is_some() => x.as_str() <= y.as_str(),
            (Some((x, _)), Some((y, _))) => x <= y,
        };
    }
    py(b).str() <= py(a).str()
}

/// `Condition.create_from_instance`: sorts the two items of each `Fn::Equals` it meets, those of the conditions it names
/// too. `Err` is the ValueError that ends the walk. `conditions` holds the others (`None`: being read further up).
/// shortcut: past `budget` steps a condition named by another is not sorted again; cfn-lint takes minutes there.
fn sort_condition(n: &mut Node, conditions: &mut [(String, Option<Node>)], budget: &mut u32, changed: &mut bool) -> Result<(), ()> {
    use crate::load::Kind;
    let Kind::Map(m) = &mut n.kind else { return Err(()) };
    let [(key, value)] = m.as_mut_slice() else { return Err(()) };
    let Py::Str(name) = py(key) else { return Err(()) };
    if name == "Condition" {
        let target = value.as_str().ok_or(())?;
        if let Some(i) = conditions.iter().position(|(c, _)| c == target).filter(|_| *budget > 0)
            && let Some(mut other) = conditions[i].1.take()
        {
            *budget -= 1;
            let _ = sort_condition(&mut other, conditions, budget, changed);
            conditions[i].1 = Some(other);
        }
        return Ok(());
    }
    if !matches!(&*name, "Fn::And" | "Fn::Or" | "Fn::Not" | "Fn::Equals") {
        return Err(());
    }
    let Kind::Seq(items) = &mut value.kind else { return Err(()) };
    if name == "Fn::Equals" {
        let [a, b] = items.as_mut_slice() else { return Err(()) };
        if sorts_before(b, a) {
            std::mem::swap(a, b);
            *changed = true;
        }
        return if a.is_seq() || b.is_seq() { Err(()) } else { Ok(()) };
    }
    for item in items.iter_mut() {
        sort_condition(item, conditions, budget, changed)?;
    }
    if name == "Fn::Not" && items.len() != 1 { Err(()) } else { Ok(()) }
}

/// The template once cfn-lint has read its conditions (`create_context_for_template`): the `Fn::Equals` of `Conditions`
/// are sorted in place, so every rule after that, its messages and its positions see the new order. `None`: no change.
pub fn sort_equals(t: &Node) -> Option<Node> {
    let c = t.get("Conditions").filter(|c| c.is_map())?;
    let mut values: Vec<(String, Option<Node>)> = c.entries().iter().map(|(k, v)| (if matches!(py(k), Py::Str(_)) { k.as_str().unwrap_or_default().to_string() } else { String::new() }, Some(v.clone()))).collect();
    let (mut budget, mut changed) = (100_000, false);
    for i in (0..values.len()).filter(|i| matches!(py(&c.entries()[*i].0), Py::Str(_))) {
        if let Some(mut v) = values[i].1.take() {
            let _ = sort_condition(&mut v, &mut values, &mut budget, &mut changed);
            values[i].1 = Some(v);
        }
    }
    if !changed {
        return None;
    }
    let mut sorted = t.clone();
    let crate::load::Kind::Map(m) = &mut sorted.kind else { return None };
    let section = m.iter_mut().rev().find(|(k, _)| k.as_str() == Some("Conditions"))?;
    let crate::load::Kind::Map(m) = &mut section.1.kind else { return None };
    for (e, (_, v)) in m.iter_mut().zip(values) {
        e.1 = v?;
    }
    Some(sorted)
}

/// Items of Fn::Equals may be one of eight functions, which other rules check; only the other values are typed here.
fn condition_function_of_string(n: &Node) -> Option<()> {
    const ALLOWED: [&str; 8] = ["Ref", "Fn::FindInMap", "Fn::Sub", "Fn::Join", "Fn::Select", "Fn::Split", "Fn::Length", "Fn::ToJsonString"];
    let e = n.entries();
    (e.len() == 1 && matches!(py(&e[0].0), Py::Str(s) if ALLOWED.contains(&s.as_ref()))).then_some(())
}

/// E8001 and the condition functions, on the `Conditions` section.
pub fn conditions(t: &Node, out: &mut Vec<Finding>) {
    let Some(section) = t.entry("Conditions") else { return };
    let c = &section.1;
    // the context's condition names (rules_resources::conditions): none at all when a parameter's scalar `AllowedValues`
    // makes `Conditions.create_from_instance` raise (Linux lot 3022 lo/004645: "'isPrimary' is not one of []")
    let names = if crate::rules_resources::conditions().is_some_and(|n| n.is_empty()) { Vec::new() } else { c.entries().iter().map(|(k, _)| py(k)).collect() };
    let mut w = Walk { names, dynamic: dynamic_patterns(), template: t, found: Vec::new() };
    let mut path = vec![Seg::Key(section)];
    // a section of one condition named like a condition function is that function (`FunctionFilter.filter`)
    if let Some((name, entry)) = condition_function(c) {
        w.err(function_rule(name), format!("{} is not of type 'object'", py(c).repr()), &path, None);
        w.function(name, entry, &mut path, None);
    } else if w.handed_off(c, &path) || transform(c, &path) {
        return;
    } else if !c.is_map() {
        w.err("E8001", format!("{} is not of type 'object'", py(c).repr()), &path, None);
    } else {
        // `conditions.json` has no `properties`: every condition is an extra of `additionalProperties`, a Python
        // set, so the errors come in the set's order (09/12 trial: one-line JSON prints them in that order); a
        // `Fn::Transform` key is no extra
        let entries: Vec<&(Node, Node)> = c.entries().iter().filter(|(k, _)| k.as_str() != Some("Fn::Transform")).collect();
        let keys: Vec<Option<String>> = entries.iter().map(|(k, _)| match py(k) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect();
        let order = crate::pyhash::set_order(&keys).filter(|o| o.len() == keys.len()).unwrap_or_else(|| (0..keys.len()).collect());
        for i in order {
            let entry = entries[i];
            path.push(Seg::Key(entry));
            w.slot(&entry.1, &mut path, None);
            path.pop();
        }
    }
    if c.is_map() {
        for entry in c.entries() {
            if !matches!(py(&entry.0), Py::Str(_)) {
                w.err("E8001", format!("{} is not of type 'string'", py(&entry.0).repr()), &[Seg::Key(section), Seg::Key(entry)], None);
            }
        }
    }
    out.append(&mut w.found);
}

fn dynamic_patterns() -> (Regex, Regex) {
    (
        Regex::new("^.*{{(resolve:.+)}}.*$").expect("pattern"),
        Regex::new(r"\{\{\s+resolve\s*:\s*(?:ssm|ssm-secure|secretsmanager)\s*:").expect("pattern"),
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// E1029
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum El<'t> {
    K(&'t Node),
    I(usize),
}

impl El<'_> {
    fn is(&self, s: &str) -> bool {
        matches!(self, El::K(k) if k.as_str() == Some(s) && matches!(py(k), Py::Str(_)))
    }
    fn text(&self) -> String {
        match self {
            El::K(k) => py(k).str(),
            El::I(i) => i.to_string(),
        }
    }
}

/// Every `${name}` in a string (`\$\{[A-Za-z0-9_:\.]+\}`).
fn embedded(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'$' && b[i + 1] == b'{' {
            let mut j = i + 2;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b':' | b'.')) {
                j += 1;
            }
            if j > i + 2 && j < b.len() && b[j] == b'}' {
                out.push(&s[i..=j]);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// A string leaf with a `${...}` in it: its path as cfn-lint lists it (keys and indexes), as `Seg`s, and the leaf itself.
struct Leaf<'t> {
    path: Vec<El<'t>>,
    segs: Vec<Seg<'t>>,
    var: &'t str,
    node: &'t Node,
}

struct Strings<'t> {
    path: Vec<El<'t>>,
    segs: Vec<Seg<'t>>,
    found: Vec<Leaf<'t>>,
}

impl<'t> Strings<'t> {
    fn walk(&mut self, n: &'t Node) {
        match &n.kind {
            crate::load::Kind::Map(m) => {
                for e in m {
                    self.path.push(El::K(&e.0));
                    self.segs.push(Seg::Key(e));
                    self.walk(&e.1);
                    self.segs.pop();
                    self.path.pop();
                }
            }
            crate::load::Kind::Seq(_) => {
                for (i, v) in n.items().iter().enumerate() {
                    self.path.push(El::I(i));
                    self.segs.push(Seg::Index(i));
                    self.walk(v);
                    self.segs.pop();
                    self.path.pop();
                }
            }
            _ => {
                if let Some(text) = n.as_str() {
                    for var in embedded(text) {
                        self.found.push(Leaf { path: self.path.clone(), segs: self.segs.clone(), var, node: n });
                    }
                }
            }
        }
    }
}

fn fullmatch(key: &str, text: &str) -> bool {
    if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return key == text;
    }
    Regex::new(&format!("\\A(?:{key})\\Z")).ok().is_some_and(|r| r.search(text))
}

/// E1029: a `${...}` that names a parameter, resource or pseudo parameter in a string that Fn::Sub does not wrap.
/// Skipped for SAM templates: cfn-lint runs the rule on the template SAM generates, which this port does not build.
pub fn e1029(t: &Node, out: &mut Vec<Finding>) {
    let mut refs: Vec<String> = PSEUDOPARAMS.iter().map(|s| s.to_string()).collect();
    // cfn-lint calls `.items()` on a Parameters or Resources that is not empty: a non-mapping makes it raise
    if ["Parameters", "Resources"].iter().any(|k| t.get(k).is_some_and(|v| !v.is_map() && truthy(&py(v)))) {
        return;
    }
    if let Some(p) = t.get("Parameters").filter(|p| p.is_map()) {
        for (k, v) in p.entries() {
            if v.is_map() && v.get("Type").is_some() && k.as_str().is_some() {
                refs.push(k.as_str().unwrap_or_default().to_string());
            }
        }
    }
    if let Some(r) = t.get("Resources").filter(|r| r.is_map()) {
        for (k, v) in r.entries() {
            if !v.is_map() {
                return; // cfn-lint raises on a resource that is not a mapping
            }
            let ty = v.get("Type");
            if ty.is_some_and(|ty| ty.as_str().is_none() && !matches!(py(ty), Py::Str(_))) && ty.is_some_and(|ty| !matches!(py(ty), Py::None)) {
                continue;
            }
            if let (Some(name), Some(ty)) = (k.as_str(), ty.and_then(Node::as_str).filter(|s| !s.is_empty())) {
                refs.push(if ty.ends_with("::MODULE") { format!("{name}.*") } else { name.to_string() });
            }
        }
    }
    let mut strings = Strings { path: Vec::new(), segs: Vec::new(), found: Vec::new() };
    strings.walk(t);
    let main = strings.found.len();
    // `match_values` walks `cfn.template.get("Globals", {})` a second time, its paths starting below `Globals`
    // (SAM is not translated in 1.61.0, only its Globals merged): they are looked up from the template root
    if let Some(g) = t.get("Globals") {
        strings.walk(g);
    }
    let mut seen: Vec<(String, Pos)> = Vec::new();
    let first = out.len();
    for (i, Leaf { path, segs, var, node }) in strings.found.into_iter().enumerate() {
        let globals = i >= main;
        if matches!(path.first(), Some(f) if f.is("Description") || f.is("Parameters") || f.is("Mappings")) {
            continue;
        }
        if macro_parameter(t, &path) {
            continue;
        }
        match step_functions(t, &path, var) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(what) => {
                // the `reduce(c.get(k, {}))` met a value that is not a mapping: cfn-lint drops every match of the rule
                out.truncate(first);
                out.push(crate::rules_solo::raised("E1029", format!("'{what}' object has no attribute 'get'")));
                return;
            }
        }
        if api_exception(t, &path, var, node) {
            continue;
        }
        if path.iter().any(|p| p.is("Fn::Sub")) || (!path.is_empty() && parent_key(&path).is("TemplateBody")) {
            continue;
        }
        let name = var[2..var.len() - 1].trim();
        let definition = path.iter().any(|p| p.is("DefinitionString"));
        // an attribute needs the resource type's schema: only a plain Ref (or DefinitionString) is decided here
        if !(refs.iter().any(|r| fullmatch(r, name)) || definition) {
            continue;
        }
        let shown: Vec<String> = path.iter().map(El::text).collect();
        let message = format!("Found an embedded parameter \"{var}\" outside of an \"Fn::Sub\" at {}", shown.join("/"));
        if !globals && crate::rules_resources::suppressed(t, "E1029", &segs) {
            continue;
        }
        let (start, end) = if globals {
            let steps: Vec<crate::rules_sections::Step> = path.iter().map(|p| match p {
                El::K(k) => crate::rules_sections::Step::Key(k),
                El::I(i) => crate::rules_sections::Step::Index(*i),
            }).collect();
            crate::rules_sections::locate(t, &steps)
        } else {
            position(&segs, Some(node))
        };
        if seen.iter().any(|(m, s)| *m == message && *s == start) {
            continue;
        }
        seen.push((message.clone(), start));
        let json = path.iter().map(|p| match p {
            El::K(k) => crate::rules::seg_key(k),
            El::I(i) => crate::rules::PathSeg::Num(i.to_string()),
        }).collect();
        out.push(Finding { path: Some(json), parent: None, rule: "E1029", message, start, end });
    }
}

/// cfn-lint 1.64 `_api_exceptions`: inside an API Gateway OpenAPI body, API Gateway itself resolves
/// `${stageVariables.*}`, `${AWS::AccountId}`, `${AWS::Partition}` and `${AWS::Region}`, except inside a
/// `{{resolve:...}}` dynamic reference.
fn api_exception(t: &Node, path: &[El], var: &str, node: &Node) -> bool {
    let stage = var.starts_with("${stageVariables.") && var.ends_with('}') && !var.contains('\n');
    let pseudo = ["AWS::AccountId", "AWS::Partition", "AWS::Region"].contains(&var[2..var.len() - 1].trim());
    if !(stage || pseudo) || !apigateway_body(t, path) {
        return false;
    }
    let Some(text) = node.as_str() else { return true };
    !in_dynamic_reference(text, var)
}

/// `_is_apigateway_body` (the path without the variable).
fn apigateway_body(t: &Node, path: &[El]) -> bool {
    if path.len() + 1 < 4 || !path[0].is("Resources") || !path[2].is("Properties") {
        return false;
    }
    let El::K(name) = &path[1] else { return false };
    let Some(res) = t.get("Resources").and_then(|r| r.entries().iter().rev().find(|(k, _)| py(k).repr() == py(name).repr()).map(|(_, v)| v)) else { return false };
    if !res.is_map() {
        return false;
    }
    let Some(Py::Str(ty)) = res.get("Type").map(py) else { return false };
    let body = match ty.as_ref() {
        "AWS::ApiGateway::RestApi" | "AWS::ApiGatewayV2::Api" => "Body",
        "AWS::Serverless::Api" | "AWS::Serverless::HttpApi" => "DefinitionBody",
        _ => return false,
    };
    let mut index = 3;
    while index < path.len() {
        if path[index].is("Fn::If") && matches!(path.get(index + 1), Some(El::I(_))) {
            index += 2;
            continue;
        }
        if !path[index].is(body) {
            return false;
        }
        let through = ["Fn::If", "Fn::Join", "Fn::Select", "Fn::Split", "Fn::ToJsonString"];
        return !path[index + 1..].iter().any(|p| matches!(p, El::K(k) if matches!(py(k), Py::Str(s) if s.starts_with("Fn::") && !through.contains(&s.as_ref()))));
    }
    false
}

/// `\{\{resolve:[^}]*VAR[^}]*\}\}` found in the string.
fn in_dynamic_reference(text: &str, var: &str) -> bool {
    let mut from = 0;
    while let Some(p) = text[from..].find("{{resolve:").map(|i| i + from) {
        let mut q = p + 10;
        loop {
            if text[q..].starts_with(var) {
                let r = q + var.len();
                if let Some(k) = text[r..].find('}').map(|i| i + r)
                    && text[k + 1..].starts_with('}')
                {
                    return true;
                }
            }
            match text[q..].chars().next() {
                Some('}') | None => break,
                Some(c) => q += c.len_utf8(),
            }
        }
        from = p + 1;
    }
    false
}

/// `_parent_key`: the key that holds the string, looking through Fn::If branches.
fn parent_key<'a, 't>(path: &'a [El<'t>]) -> &'a El<'t> {
    // `path` here omits the variable, so the key that holds the string is the last element
    let mut index = path.len().saturating_sub(1);
    while index >= 2 && path[index - 1].is("Fn::If") && matches!(path[index], El::I(1 | 2)) {
        index -= 2;
    }
    &path[index]
}

/// `_is_macro_parameter`: what sits under Fn::Transform is passed on unevaluated, except AWS::Include.
fn macro_parameter(t: &Node, path: &[El]) -> bool {
    let Some(at) = path.iter().position(|p| p.is("Fn::Transform")) else { return false };
    let mut index = at + 1;
    if matches!(path.get(index), Some(El::I(_))) {
        index += 1;
    }
    let mut node = t;
    for el in &path[..index.min(path.len())] {
        let next = match (&node.kind, el) {
            (crate::load::Kind::Map(m), El::K(k)) => m.iter().rev().find(|(kk, _)| crate::schema::py_eq(&py(kk), &py(k))).map(|(_, v)| v),
            (crate::load::Kind::Seq(s), El::I(i)) => s.get(*i),
            _ => None,
        };
        match next {
            Some(n) => node = n,
            None => return true,
        }
    }
    !(node.is_map() && node.get("Name").and_then(Node::as_str) == Some("AWS::Include"))
}

/// `_validate_step_functions`: a state machine's DefinitionSubstitutions entry makes the variable legal.
/// `reduce(lambda c, k: c.get(k, {}), …)`: a missing key gives `{}`, a value that is not a mapping raises (`Err`).
fn step_functions(t: &Node, path: &[El], var: &str) -> Result<bool, &'static str> {
    for key in ["DefinitionString", "Definition"] {
        let Some(index) = path.iter().position(|p| p.is(key)) else { continue };
        let mut node = Some(t);
        let steps = path[..index].iter().map(|e| e.text()).chain(["DefinitionSubstitutions".to_string(), var[2..var.len() - 1].to_string()]);
        for step in steps {
            let Some(n) = node else { break };
            if !n.is_map() {
                return Err(crate::rules_solo::type_name(n));
            }
            node = n.get(&step);
        }
        if node.is_some_and(|n| truthy(&py(n))) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One item of `Fn::And`/`Fn::Or` in `Rules` against `or.json`'s `then` branch.
fn rules_bool_item<'t>(t: &'t Node, item: &'t Node, path: &[Seg<'t>], rule: &'static str, out: &mut Vec<Finding>) {
    const FUNCTIONS: [&str; 11] = ["Condition", "Fn::Equals", "Fn::Not", "Fn::And", "Fn::Or", "Fn::Contains", "Fn::EachMemberEquals", "Fn::EachMemberIn", "Fn::RefAll", "Fn::ValueOf", "Fn::ValueOfAll"];
    let message = match py(item) {
        Py::Bool(_) | Py::None => return,
        Py::Str(s) if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false") => return,
        // a dynamic reference is a function to cfn-lint's filter: no type check (PC lot 208 lo/006343)
        Py::Str(s) if crate::schema::dyn_ref().0.search(&s) => return,
        _ => match item.entries() {
            [(k, v)] if k.as_str().is_some_and(|k| FUNCTIONS.contains(&k)) => {
                if k.as_str() != Some("Condition") {
                    return;
                }
                // `Condition`: the name against the template's conditions
                let (Some(names), Py::Str(name)) = (crate::rules_resources::conditions(), py(v)) else { return };
                if names.iter().any(|n| *n == *name) {
                    return;
                }
                let list: Vec<String> = names.iter().map(|n| crate::load::py_repr(n)).collect();
                let mut e = crate::schema::VError::new(format!("{} is not one of [{}]", crate::load::py_repr(&name), list.join(", ")));
                e.rule = Some("E8007");
                e.path.push_back(Seg::Key(&item.entries()[0]));
                crate::rules_schema::convert_as(&e, path, t, "E8007", out);
                return;
            }
            _ => format!("{} is not of type 'boolean'", py(item).repr()),
        },
    };
    let mut e = crate::schema::VError::new(message);
    e.rule = Some(rule);
    crate::rules_schema::convert_as(&e, path, t, rule, out);
}

/// The rules of this module, in the order cfn-lint's runner would reach them (output is sorted by the caller).
/// E1020 in `Rules`: E1701 (`Assertions/*/Assert`) and E1702 (`RuleCondition`) run `{"type": "boolean"}`; of what
/// reaches E1020 only a `Ref` that is an item of `Fn::Equals` (also under `Fn::And`, `Fn::Not`, `Fn::Or`) is ported,
/// with the template's resources among the names (`Fn::Contains`, `Fn::EachMemberEquals` stay silent, as in cfn-lint).
pub fn rules_equals(t: &Node, out: &mut Vec<Finding>) {
    fn walk<'t>(t: &'t Node, v: &'t Node, path: &mut Vec<Seg<'t>>, out: &mut Vec<Finding>, depth: usize, owner: Option<&'static str>) {
        let [entry] = v.entries() else { return };
        let Py::Str(name) = py(&entry.0) else { return };
        if depth > 20 {
            return;
        }
        // the function's own schema (`equals.json`, `or.json`, `not.json`): a list of so many items, under the rule of
        // the outermost condition function (Linux lot 3027 lo/001094: `Fn::Not: []`)
        let own = match name.as_ref() {
            "Fn::Equals" => Some(("E8003", 2, 2)),
            "Fn::And" => Some(("E8004", 2, 10)),
            "Fn::Not" => Some(("E8005", 1, 1)),
            "Fn::Or" => Some(("E8006", 2, 10)),
            _ => None,
        };
        // (`items` comes before `maxItems`/`minItems`: the item errors print first; lot 3027 probe rq2.json)
        let structure = own.and_then(|(rule, min, max)| {
            let n = entry.1.items().len();
            let message = if !entry.1.is_seq() {
                if matches!(py(&entry.1), Py::Str(s) if crate::schema::dyn_ref().0.search(&s)) {
                    return None;
                }
                format!("{} is not of type 'array'", py(&entry.1).repr())
            } else if n > max {
                format!("expected maximum item count: {max}, found: {n}")
            } else if n < min {
                format!("expected minimum item count: {min}, found: {n}")
            } else {
                return None;
            };
            let rule = owner.unwrap_or(rule);
            let mut e = crate::schema::VError::new(message);
            e.rule = Some(rule);
            Some((e, rule))
        });
        path.push(Seg::Key(entry));
        if !entry.1.is_seq() {
            if let Some((e, rule)) = &structure {
                crate::rules_schema::convert_as(e, path, t, rule, out);
            }
            path.pop();
            return;
        }
        for (i, item) in entry.1.items().iter().enumerate() {
            path.push(Seg::Index(i));
            match name.as_ref() {
                "Fn::Equals" => {
                    // an item that is a mapping but no function, or a list: not of type 'string'
                    if (item.is_map() && crate::schema::is_function(&crate::schema::Inst::of(item)).is_none()) || item.is_seq() || matches!(py(item), Py::None) {
                        let rule = owner.unwrap_or("E8003");
                        let mut e = crate::schema::VError::new(format!("{} is not of type 'string'", py(item).repr()));
                        e.rule = Some(rule);
                        crate::rules_schema::convert_as(&e, path, t, rule, out);
                    }
                    crate::fn_schema::equals_item(t, item, path, true, owner.unwrap_or("E8003"), out)
                }
                "Fn::And" | "Fn::Or" => {
                    // `or.json` items in `Rules`: a boolean (loose: "true"/"false" too) or one of the rule functions;
                    // anything else is not of type 'boolean', under the rule of the outermost condition function
                    // (Linux lot 3027 lo/001978; an `Fn::And` inside an `Fn::Or` reports E8006, inside an `Fn::Not` E8005)
                    let rule = owner.unwrap_or(if name == "Fn::And" { "E8004" } else { "E8006" });
                    rules_bool_item(t, item, path, rule, out);
                    walk(t, item, path, out, depth + 1, Some(rule))
                }
                "Fn::Not" => {
                    let rule = owner.unwrap_or("E8005");
                    rules_bool_item(t, item, path, rule, out);
                    walk(t, item, path, out, depth + 1, Some(rule))
                }
                _ => {}
            }
            path.pop();
        }
        if let Some((e, rule)) = &structure {
            crate::rules_schema::convert_as(e, path, t, rule, out);
        }
        path.pop();
    }
    let Some(section) = t.entry("Rules").filter(|s| s.1.is_map()) else { return };
    // `rules/configuration.json`: every rule is an extra of `additionalProperties` (a Python set, so the rules come in
    // the set's order) and its `properties` list `Assertions` before `RuleCondition` (lot 207 lo/006059)
    let entries = section.1.entries();
    let keys: Vec<Option<String>> = entries.iter().map(|(k, _)| match py(k) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect();
    let order = crate::pyhash::set_order(&keys).filter(|o| o.len() == keys.len()).unwrap_or_else(|| (0..keys.len()).collect());
    for rule in order.into_iter().map(|i| &entries[i]).filter(|r| r.1.is_map()) {
        let mut path = vec![Seg::Key(section), Seg::Key(rule)];
        if let Some(a) = rule.1.entry("Assertions").filter(|a| a.1.is_seq()) {
            path.push(Seg::Key(a));
            for (i, item) in a.1.items().iter().enumerate() {
                let Some(assert) = item.entry("Assert") else { continue };
                path.push(Seg::Index(i));
                path.push(Seg::Key(assert));
                walk(t, &assert.1, &mut path, out, 0, None);
                path.truncate(path.len() - 2);
            }
            path.pop();
        }
        if let Some(c) = rule.1.entry("RuleCondition") {
            path.push(Seg::Key(c));
            walk(t, &c.1, &mut path, out, 0, None);
            path.pop();
        }
    }
}

/// The rules of this module. The `Conditions` checks run inside cfn-lint's template walk (E1001), which visits
/// `Conditions` before `Outputs`, `Parameters` and `Resources`: their findings go in at `walk_start`, the place in
/// `out` where the schema walk's own findings begin (ties of rule and line print in that order; 09/12 order check,
/// lot 207 lo/003622).
pub fn run(pre: &Node, t: &Node, out: &mut Vec<Finding>, walk_start: usize) {
    let mut found = Vec::new();
    w7001(pre, t, &mut found);
    e2015(t, &mut found);
    e1029(t, &mut found);
    let cond = found.len();
    conditions(t, &mut found);
    let cond_end = found.len();
    rules_equals(t, &mut found);
    let all = crate::rules::unproven();
    let mut seen: Vec<(&str, String, Pos, Pos)> = Vec::new();
    let mut walked = Vec::new();
    for (i, f) in found.into_iter().enumerate() {
        if (all || f.rule == "E0002" || crate::rules::IMPLEMENTED.contains(&f.rule)) && !seen.iter().any(|(r, m, s, e)| *r == f.rule && *m == f.message && *s == f.start && *e == f.end) {
            seen.push((f.rule, f.message.clone(), f.start, f.end));
            if (cond..cond_end).contains(&i) && f.rule != "E0002" { walked.push(f) } else { out.push(f) }
        }
    }
    let at = walk_start.min(out.len());
    out.splice(at..at, walked);
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (probes in snip12).
    use super::*;
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let t = sort_equals(&t).unwrap_or(t);
        let mut out = Vec::new();
        w7001(&t, &t, &mut out);
        e2015(&t, &mut out);
        e1029(&t, &mut out);
        conditions(&t, &mut out);
        let mut v: Vec<String> = out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect();
        v.sort();
        v
    }

    #[test]
    fn unused_mapping() {
        let y = "Mappings:
  Used:
    a: {b: c}
  Lost:
    a: {b: c}
Resources:
  T:
    Type: AWS::SNS::Topic
    Properties:
      TopicName: !FindInMap [Used, a, b]
";
        assert_eq!(lint(y), ["4:3:4:7:W7001:Mapping 'Lost' is defined but not used"]);
    }

    #[test]
    fn default_outside_constraints() {
        let y = "Parameters:
  A:
    Type: Number
    Default: 1
    MinValue: 5
  B:
    Type: String
    Default: x
    AllowedValues: [a, b]
";
        assert_eq!(lint(y), ["4:5:4:12:E2015:Default should be equal to or higher than MinValue", "8:5:8:12:E2015:Default should be a value within AllowedValues"]);
    }

    #[test]
    fn condition_function_shapes() {
        let y = "Conditions:
  A: !Equals {Ref: P}
  C: !Not [!Equals [a, b, c]]
  E: !Or [!Equals [a, b]]
  I: {Fn::Equals: [a, b], Condition: A}
  O: [a]
  T: 5
";
        assert_eq!(
            lint(y),
            [
                "2:3:2:4:E8003:{'Ref': 'P'} is not of type 'array'",
                "3:3:3:4:E8005:expected maximum item count: 2, found: 3",
                "4:3:4:4:E8006:expected minimum item count: 2, found: 1",
                "5:3:5:4:E8001:{'Fn::Equals': ['a', 'b'], 'Condition': 'A'} is not of type 'boolean'",
                "6:3:6:4:E8001:['a'] is not of type 'boolean'",
                "7:3:7:4:E8001:5 is not of type 'boolean'"
            ]
        );
    }

    #[test]
    fn equals_lists_are_sorted_in_place_like_cfn_lint() {
        // cfn-lint sorts the two items of a condition's Fn::Equals, so the variable is item 0 in the message
        let y = "Conditions:
  C: !Equals [a, \"${AWS::Region}\"]
";
        assert_eq!(lint(y), ["2:18:2:34:E1029:Found an embedded parameter \"${AWS::Region}\" outside of an \"Fn::Sub\" at Conditions/C/Fn::Equals/0"]);
    }
}
