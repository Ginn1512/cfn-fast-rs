//! The condition solver every rule shares: cfn-lint 1.61.0's two condition classes, without sympy.
//!
//! * [`Tpl`] is `cfnlint.conditions.Conditions` (template level: `check_implies`, `is_always_true`; W1001, E3005).
//!   A condition is built only when its whole tree is: the constructor recurses into every `Condition` it names, so a
//!   reference to a broken or cyclic condition breaks it too. An `Equal` sorts its sides by `json.dumps`, keeps
//!   literals as `str()`, a mapping as its parameter; two literals (or one parameter twice) are `BooleanTrue/False`.
//!   `_build_cnf`: an Equals that is not constant cannot hold with an earlier one sharing a parameter (NAND); with
//!   `AllowedValues`, an Equals of a string outside the list (or already taken) is `BooleanFalse`, and once the list
//!   is used up one Equals of that parameter holds.
//! * [`Context`] is `cfnlint.context.conditions.Conditions` (`_is_satisfiable`: W1028, scenario enumeration): every
//!   Equals is a free symbol (constants too), `Condition: X` is the symbol `X`, a broken condition is the symbol of
//!   `Equals [None, None]` (shared); NAND only between `string == {mapping}` Equals of one mapping with different
//!   strings; a covered `AllowedValues` list makes one of its Equals true.
//!
//! Both encode to CNF with Tseitin variables (linear in the template: never the 2^n of distributing And over Or that
//! makes cfn-lint hang on many conditions, issues #4406, #2212) and answer with a small DPLL solver (two watched
//! literals), memoized per query. [`prepare`] rebuilds the state for every template.
use crate::load::{Kind, Node, py_repr};
use crate::schema::{FUNCTIONS, Py, py};
use std::cell::RefCell;
use std::collections::HashMap;

/// The context parameters' `allowed_values` (`rules_resources::context_allowed`).
type CtxAllowed = [(String, Vec<Option<String>>)];

/// A boolean expression over solver variables.
#[derive(Clone)]
enum E {
    T,
    F,
    V(i32),
    Not(Box<E>),
    And(Vec<E>),
    Or(Vec<E>),
}

/// Clauses over variables 1..=n; variable 1 is the constant true.
#[derive(Default)]
struct Cnf {
    n: u32,
    clauses: Vec<Vec<i32>>,
    empty: bool,
    memo: RefCell<HashMap<Vec<i32>, bool>>,
}

impl Cnf {
    fn new() -> Self {
        Cnf { n: 1, ..Cnf::default() }
    }

    fn var(&mut self) -> i32 {
        self.n += 1;
        self.n as i32
    }

    fn clause(&mut self, mut c: Vec<i32>) {
        c.sort_unstable();
        c.dedup();
        if c.windows(2).any(|w| w[0] == -w[1]) || c.contains(&1) {
            return;
        }
        c.retain(|&l| l != -1);
        if c.is_empty() {
            self.empty = true;
        } else {
            self.clauses.push(c);
        }
    }

    /// Tseitin: a literal equivalent to `e` (one fresh variable per And/Or of two or more terms).
    fn lit(&mut self, e: &E) -> i32 {
        match e {
            E::T => 1,
            E::F => -1,
            E::V(v) => *v,
            E::Not(x) => -self.lit(x),
            E::And(xs) | E::Or(xs) => {
                let s = if matches!(e, E::And(_)) { 1 } else { -1 };
                let ls: Vec<i32> = xs.iter().map(|x| self.lit(x)).collect();
                match ls.as_slice() {
                    [] => s,
                    [l] => *l,
                    _ => {
                        let x = self.var();
                        for &l in &ls {
                            self.clause(vec![-x * s, l * s]);
                        }
                        let mut all: Vec<i32> = ls.iter().map(|l| -l * s).collect();
                        all.push(x * s);
                        self.clause(all);
                        x
                    }
                }
            }
        }
    }

    fn assert(&mut self, e: &E) {
        let l = self.lit(e);
        self.clause(vec![l]);
    }

    fn equiv(&mut self, sym: i32, e: &E) {
        let l = self.lit(e);
        self.clause(vec![-sym, l]);
        self.clause(vec![sym, -l]);
    }

    /// Whether the clauses and the `assume` literals hold together (memoized on the sorted literals).
    fn sat(&self, assume: &[i32]) -> bool {
        let mut key = assume.to_vec();
        key.sort_unstable();
        key.dedup();
        if let Some(&r) = self.memo.borrow().get(&key) {
            return r;
        }
        let r = !self.empty && dpll(self.n as usize, &self.clauses, &key);
        self.memo.borrow_mut().insert(key, r);
        r
    }
}

fn lv(val: &[i8], l: i32) -> i8 {
    let v = val[l.unsigned_abs() as usize];
    if l < 0 { -v } else { v }
}

fn wi(l: i32) -> usize {
    l.unsigned_abs() as usize * 2 + usize::from(l < 0)
}

/// DPLL with unit propagation over two watched literals, false first, that learns from a conflict: the clause its first
/// unique implication point gives is kept, and the search goes back to the level that clause speaks of. Without it a
/// contradiction among a few conditions was found again under every assignment of the unrelated ones (twice the time
/// for each condition more: convox/rack, 109 conditions, never ended).
fn dpll(n: usize, clauses: &[Vec<i32>], assume: &[i32]) -> bool {
    const NONE: usize = usize::MAX;
    let mut cl: Vec<Vec<i32>> = clauses.to_vec();
    let mut val = vec![0i8; n + 1];
    // the clause that forced a variable, and the decision level it was set at
    let (mut why, mut level) = (vec![NONE; n + 1], vec![0usize; n + 1]);
    let mut watch: Vec<Vec<u32>> = vec![Vec::new(); 2 * n + 2];
    let mut trail: Vec<i32> = Vec::new();
    // where each decision level starts in the trail
    let mut starts: Vec<usize> = Vec::new();
    let mut units: Vec<i32> = assume.to_vec();
    units.push(1);
    for (i, c) in cl.iter().enumerate() {
        if c.len() == 1 {
            units.push(c[0]);
        } else {
            watch[wi(c[0])].push(i as u32);
            watch[wi(c[1])].push(i as u32);
        }
    }
    for u in units {
        match lv(&val, u) {
            1 => {}
            -1 => return false,
            _ => {
                val[u.unsigned_abs() as usize] = if u > 0 { 1 } else { -1 };
                trail.push(u);
            }
        }
    }
    let mut qhead = 0;
    let mut next = 1usize;
    let mut seen = vec![false; n + 1];
    loop {
        let mut conflict = NONE;
        while qhead < trail.len() && conflict == NONE {
            let f = -trail[qhead];
            qhead += 1;
            let list = std::mem::take(&mut watch[wi(f)]);
            let mut kept: Vec<u32> = Vec::with_capacity(list.len());
            for (at, &ci) in list.iter().enumerate() {
                let c = &mut cl[ci as usize];
                if c[0] == f {
                    c.swap(0, 1);
                }
                let other = c[0];
                if lv(&val, other) == 1 {
                    kept.push(ci);
                    continue;
                }
                if let Some(j) = (2..c.len()).find(|&j| lv(&val, c[j]) != -1) {
                    c.swap(1, j);
                    watch[wi(c[1])].push(ci);
                    continue;
                }
                kept.push(ci);
                if lv(&val, other) == -1 {
                    conflict = ci as usize;
                    kept.extend_from_slice(&list[at + 1..]);
                    break;
                }
                let v = other.unsigned_abs() as usize;
                val[v] = if other > 0 { 1 } else { -1 };
                (why[v], level[v]) = (ci as usize, starts.len());
                trail.push(other);
            }
            watch[wi(f)] = kept;
        }
        if conflict == NONE {
            while next <= n && val[next] != 0 {
                next += 1;
            }
            if next > n {
                return true;
            }
            starts.push(trail.len());
            val[next] = -1;
            (why[next], level[next]) = (NONE, starts.len());
            trail.push(-(next as i32));
            continue;
        }
        if starts.is_empty() {
            return false;
        }
        // resolve the conflict backwards along the trail until one literal of this level is left
        let mut learnt: Vec<i32> = vec![0];
        let (mut open, mut at, mut from) = (0usize, trail.len(), conflict);
        let point = loop {
            for &l in &cl[from] {
                let v = l.unsigned_abs() as usize;
                if !seen[v] && level[v] > 0 && lv(&val, l) == -1 {
                    seen[v] = true;
                    if level[v] == starts.len() { open += 1 } else { learnt.push(l) }
                }
            }
            let l = loop {
                at -= 1;
                if seen[trail[at].unsigned_abs() as usize] {
                    break trail[at];
                }
            };
            let v = l.unsigned_abs() as usize;
            open -= 1;
            if open == 0 {
                break l;
            }
            seen[v] = false;
            from = why[v];
        };
        learnt[0] = -point;
        for l in &learnt {
            seen[l.unsigned_abs() as usize] = false;
        }
        // back to the last level the other literals were set at (0 when there is none)
        let back = (1..learnt.len()).max_by_key(|&i| level[learnt[i].unsigned_abs() as usize]);
        if let Some(i) = back {
            learnt.swap(1, i);
        }
        let to = back.map_or(0, |_| level[learnt[1].unsigned_abs() as usize]);
        for l in trail.drain(starts[to]..) {
            val[l.unsigned_abs() as usize] = 0;
        }
        starts.truncate(to);
        (qhead, next) = (trail.len(), 1);
        let v = point.unsigned_abs() as usize;
        val[v] = if point > 0 { -1 } else { 1 };
        (why[v], level[v]) = (if learnt.len() > 1 { cl.len() } else { NONE }, to);
        trail.push(-point);
        if learnt.len() > 1 {
            watch[wi(learnt[0])].push(cl.len() as u32);
            watch[wi(learnt[1])].push(cl.len() as u32);
            cl.push(learnt);
        }
    }
}

/// `_make_hashable` of a loaded value as text: mappings as their items sorted by key, lists as tuples, scalars as
/// `repr()` (what makes two `get_hash` equal). `_cached_hash` is an `lru_cache`, so values Python calls equal share one
/// hash: `True` is `1` is `1.0`.
fn hk(n: &Node) -> String {
    match &n.kind {
        Kind::Map(m) => {
            let mut kv: Vec<(String, String)> = m.iter().map(|(k, v)| (if let Py::Str(s) = py(k) { s.into_owned() } else { py(k).repr() }, hk(v))).collect();
            kv.sort();
            format!("({})", kv.iter().map(|(k, v)| format!("({},{v})", py_repr(k))).collect::<Vec<_>>().join(","))
        }
        Kind::Seq(s) => format!("[{}]", s.iter().map(hk).collect::<Vec<_>>().join(",")),
        Kind::Scalar { .. } => match py(n) {
            Py::Bool(b) => u8::from(b).to_string(),
            Py::Float(f) if f.fract() == 0.0 => format!("{:.0}", f + 0.0),
            p => p.repr(),
        },
    }
}

fn hk_ref(name: &str) -> String {
    format!("(({},{}))", py_repr("Ref"), py_repr(name))
}

/// Python's `str()` of a loaded value; `None` for dates (cfn-lint's `json.dumps` and `isinstance` checks reject them).
fn py_text(n: &Node) -> Option<String> {
    Some(match py(n) {
        Py::Str(s) => s.into_owned(),
        Py::Date(..) | Py::DateTime(_) => return None,
        p => p.repr(),
    })
}

fn has_date(n: &Node) -> bool {
    matches!(py(n), Py::Date(..) | Py::DateTime(_)) || n.items().iter().any(has_date) || n.entries().iter().any(|(_, v)| has_date(v))
}

/// `json.dumps(value)` (default separators, `ensure_ascii`), the sort key of a template-level `Equal`.
fn json_dumps(n: &Node, out: &mut String) {
    match &n.kind {
        Kind::Map(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                json_str(&py_text(k).unwrap_or_default(), out);
                out.push_str(": ");
                json_dumps(v, out);
            }
            out.push('}');
        }
        Kind::Seq(s) => {
            out.push('[');
            for (i, v) in s.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                json_dumps(v, out);
            }
            out.push(']');
        }
        Kind::Scalar { .. } => match py(n) {
            Py::Str(s) => json_str(&s, out),
            Py::None => out.push_str("null"),
            Py::Bool(b) => out.push_str(if b { "true" } else { "false" }),
            p => out.push_str(&p.repr()),
        },
    }
}

fn json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `is_function`: a one-key mapping whose key is a function name (`FUNCTIONS_ALL`).
fn is_function(n: &Node) -> Option<(String, &Node)> {
    let [(k, v)] = n.entries() else { return None };
    let Py::Str(k) = py(k) else { return None };
    let all = ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition"];
    (n.is_map() && (FUNCTIONS.contains(&k.as_ref()) || all.contains(&k.as_ref()))).then(|| (k.into_owned(), v))
}

/// The value of `name` in a mapping as Python's dict keeps it (the last one written).
fn last<'a>(map: &'a Node, name: &str) -> Option<&'a Node> {
    map.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == name)).map(|(_, v)| v)
}

/// The string keys of a mapping, each once, where Python's dict keeps it (first written).
fn keys(map: &Node) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (k, _) in map.entries() {
        if let Py::Str(s) = py(k)
            && !out.iter().any(|o| *o == s)
        {
            out.push(s.into_owned());
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------------------------
// Template level: `cfnlint.conditions.Conditions`

enum T {
    Eq(usize),
    Ref(usize),
    Not(Box<T>),
    And(Vec<T>),
    Or(Vec<T>),
}

/// An `Equal`: its hash, its sides (`Ok` = a literal's `str()`, `Err` = a mapping's hash), `is_static`.
struct TEq {
    key: String,
    sides: [Result<String, String>; 2],
    fixed: Option<bool>,
    /// cfn-lint 1.64 `_equal_true_values`: for each `Ref` the Equals depends on (direct, or a `Fn::FindInMap` keyed by
    /// it), the `Ref`'s hash, the values that make the Equals true and whether it comes through a lookup
    trues: Vec<(String, Vec<String>, bool)>,
}

impl TEq {
    fn params(&self) -> impl Iterator<Item = &String> {
        self.sides.iter().filter_map(|s| s.as_ref().err())
    }
}

/// An Equals on `AWS::Region` / `AWS::Partition`: its literal, the region compared, the partition compared.
type Pseudo = (i32, Option<String>, Option<String>);

/// The Equals that depend on one `Ref`: (variable, values making it true, through a `Fn::FindInMap`).
type RefMembers = Vec<(E, Vec<String>, bool)>;

pub struct Tpl {
    cnf: Cnf,
    /// The built conditions (`_conditions`), template order, with their `__cond_` variable.
    names: Vec<(String, i32)>,
    /// For each built condition, its Equals that compare `Ref AWS::Region` / `Ref AWS::Partition` with a literal:
    /// (literal of the Equals' variable, region literal, partition literal) (`build_scenerios_on_region`).
    pseudo: Vec<(String, Vec<Pseudo>)>,
}

struct TBuild<'a> {
    conds: &'a Node,
    maps: Option<&'a Node>,
    names: Vec<String>,
    state: Vec<u8>,
    trees: Vec<Option<T>>,
    eqs: Vec<TEq>,
    depth: usize,
}

impl TBuild<'_> {
    fn build(&mut self, i: usize) -> bool {
        match self.state[i] {
            1 => return false,
            2 => return self.trees[i].is_some(),
            _ => {}
        }
        self.state[i] = 1;
        self.depth += 1;
        let v = last(self.conds, &self.names[i]).map(|v| resolve_fim(v, self.maps)).filter(|v| v.is_map() && self.depth < 120);
        let t = v.and_then(|v| self.node(v));
        self.depth -= 1;
        self.trees[i] = t;
        self.state[i] = 2;
        self.trees[i].is_some()
    }

    fn node(&mut self, v: &Node) -> Option<T> {
        let [(k, args)] = v.entries() else { return None };
        let Py::Str(k) = py(k) else { return None };
        match k.as_ref() {
            "Fn::And" | "Fn::Or" | "Fn::Not" | "Fn::Equals" if !args.is_seq() => None,
            "Fn::Equals" => self.equal(args.items()).map(T::Eq),
            "Fn::And" | "Fn::Or" | "Fn::Not" => {
                let mut cs = Vec::new();
                for c in args.items() {
                    let c = resolve_fim(c, self.maps);
                    cs.push(if c.is_map() { self.node(c)? } else { return None });
                }
                match k.as_ref() {
                    "Fn::And" => Some(T::And(cs)),
                    "Fn::Or" => Some(T::Or(cs)),
                    _ if cs.len() == 1 => cs.pop().map(|c| T::Not(Box::new(c))),
                    _ => None,
                }
            }
            "Condition" => {
                let Py::Str(name) = py(resolve_fim(args, self.maps)) else { return None };
                let j = self.names.iter().position(|n| *n == name)?;
                self.build(j).then_some(T::Ref(j))
            }
            _ => None,
        }
    }

    fn equal(&mut self, items: &[Node]) -> Option<usize> {
        let [a, b] = items else { return None };
        let (a, b) = (resolve_deep(a, self.maps), resolve_deep(b, self.maps));
        let (a, b) = (&a, &b);
        if has_date(a) || has_date(b) {
            return None;
        }
        let (mut ja, mut jb) = (String::new(), String::new());
        json_dumps(a, &mut ja);
        json_dumps(b, &mut jb);
        let (a, b) = if jb < ja { (b, a) } else { (a, b) };
        let side = |n: &Node| if n.is_map() { Err(hk(n)) } else { Ok(equals_string(n).unwrap_or_default()) };
        let sides = [side(a), side(b)];
        let mut trues = Vec::new();
        for (param, other) in [(a, &sides[1]), (b, &sides[0])] {
            let Ok(other) = other else { continue };
            if !param.is_map() {
                continue;
            }
            match is_function(param) {
                Some((k, v)) if k == "Ref" => {
                    if let Py::Str(r) = py(v) {
                        trues.push((hk_ref(&r), vec![other.clone()], false));
                    }
                }
                Some((k, v)) if k == "Fn::FindInMap" => {
                    if let Some((h, vs)) = find_in_map_true(v, self.maps, other) {
                        trues.push((h, vs, true));
                    }
                }
                _ => {}
            }
        }
        let text = |s: &Result<String, String>| match s {
            Ok(t) => py_repr(t),
            Err(h) => h.clone(),
        };
        let key = format!("({},{})", text(&sides[0]), text(&sides[1]));
        let fixed = match &sides {
            [Ok(x), Ok(y)] => Some(x == y),
            [Err(x), Err(y)] if x == y => Some(true),
            _ => None,
        };
        Some(self.eqs.iter().position(|e| e.key == key).unwrap_or_else(|| {
            self.eqs.push(TEq { key, sides, fixed, trues });
            self.eqs.len() - 1
        }))
    }

    /// `Condition.equals`: the Equals in tree order, through the conditions it names (each once).
    fn flat(&self, t: &T, out: &mut Vec<usize>, seen: &mut Vec<bool>) {
        match t {
            T::Eq(e) => {
                if !out.contains(e) {
                    out.push(*e);
                }
            }
            T::Ref(j) => {
                if !seen[*j] {
                    seen[*j] = true;
                    if let Some(t) = &self.trees[*j] {
                        self.flat(t, out, seen);
                    }
                }
            }
            T::Not(x) => self.flat(x, out, seen),
            T::And(xs) | T::Or(xs) => xs.iter().for_each(|x| self.flat(x, out, seen)),
        }
    }
}

/// cfn-lint 1.64 `_resolve_find_in_maps`: a `Fn::FindInMap` of three string keys whose lookup is a string, number or
/// boolean stands for that value in the Conditions.
fn resolve_fim<'a>(v: &'a Node, maps: Option<&'a Node>) -> &'a Node {
    let Some(("Fn::FindInMap", keys)) = (match v.entries() {
        [(k, a)] if v.is_map() => match py(k) {
            Py::Str(k) if k == "Fn::FindInMap" => Some(("Fn::FindInMap", a)),
            _ => None,
        },
        _ => None,
    }) else {
        return v;
    };
    let [k1, k2, k3] = keys.items() else { return v };
    if !keys.is_seq() {
        return v;
    }
    let mut found = maps;
    for k in [k1, k2, k3] {
        let Py::Str(k) = py(k) else { return v };
        found = found.filter(|f| f.is_map()).and_then(|f| last(f, &k));
    }
    match found {
        Some(f) if !f.is_map() && !f.is_seq() && matches!(py(f), Py::Str(_) | Py::Int(_) | Py::BigInt(_) | Py::Float(_) | Py::Bool(_)) => f,
        _ => v,
    }
}

/// `_resolve_find_in_maps` through a value: every such `Fn::FindInMap` replaced (not looked into).
fn resolve_deep(n: &Node, maps: Option<&Node>) -> Node {
    let r = resolve_fim(n, maps);
    if !std::ptr::eq(r, n) {
        return r.clone();
    }
    match &n.kind {
        Kind::Seq(s) => Node { kind: Kind::Seq(s.iter().map(|x| resolve_deep(x, maps)).collect()), ..n.clone() },
        Kind::Map(m) if !matches!(m.as_slice(), [(k, _)] if matches!(py(k), Py::Str(s) if s == "Fn::FindInMap")) => {
            Node { kind: Kind::Map(m.iter().map(|(k, v)| (k.clone(), resolve_deep(v, maps))).collect()), ..n.clone() }
        }
        _ => n.clone(),
    }
}

fn texpr(t: &T, val: &[E], sym: &[i32]) -> E {
    match t {
        T::Eq(e) => val[*e].clone(),
        T::Ref(j) => E::V(sym[*j]),
        T::Not(x) => E::Not(Box::new(texpr(x, val, sym))),
        T::And(xs) => E::And(xs.iter().map(|x| texpr(x, val, sym)).collect()),
        T::Or(xs) => E::Or(xs.iter().map(|x| texpr(x, val, sym)).collect()),
    }
}

/// Whether `Conditions._init_rules` may keep a rule, which the solver then holds true everywhere: a rule without
/// assertions, or with a function other than the condition ones (`Fn::Contains`...) in one of them, raises and is dropped.
pub fn rules_built(template: &Node) -> bool {
    fn assertion(n: &Node) -> bool {
        matches!(n.entries(), [(k, v)] if match k.as_str() {
            Some("Fn::And" | "Fn::Or" | "Fn::Not") => v.is_seq() && v.items().iter().all(assertion),
            Some("Fn::Equals") => v.is_seq(),
            Some("Condition") => true,
            _ => false,
        })
    }
    let built = |r: &Node| {
        let assertions = last(r, "Assertions").filter(|a| crate::graph::truthy(a));
        last(r, "RuleCondition").filter(|c| crate::graph::truthy(c)).is_none_or(assertion)
            && assertions.is_some_and(|a| a.items().iter().all(|x| last(x, "Assert").is_some_and(assertion)))
    };
    template.get("Rules").is_some_and(|r| r.is_map() && r.entries().iter().any(|(_, v)| v.is_map() && built(v)))
}

/// `Conditions.__init__` for a template; `None` where not ported (`Rules` with assertions, a condition name that is
/// not a string).
fn build_tpl(template: &Node, allowed: &[(String, Vec<String>)]) -> Option<Tpl> {
    let conds = template.get("Conditions").filter(|c| c.is_map());
    if conds.is_some() && rules_built(template) {
        return None;
    }
    let Some(conds) = conds else { return Some(Tpl { cnf: Cnf::new(), names: Vec::new(), pseudo: Vec::new() }) };
    if conds.entries().iter().any(|(k, _)| !matches!(py(k), Py::Str(_))) {
        return None;
    }
    let names = keys(conds);
    let n = names.len();
    let mut b = TBuild { conds, maps: template.get("Mappings"), names, state: vec![0; n], trees: (0..n).map(|_| None).collect(), eqs: Vec::new(), depth: 0 };
    for i in 0..n {
        b.build(i);
    }
    let built: Vec<usize> = (0..n).filter(|&i| b.trees[i].is_some()).collect();
    let mut cnf = Cnf::new();
    let mut val: Vec<E> = vec![E::T; b.eqs.len()];
    let mut set = vec![false; b.eqs.len()];
    let mut order: Vec<usize> = Vec::new();
    for &i in &built {
        let mut flat = Vec::new();
        let mut seen = vec![false; n];
        seen[i] = true;
        if let Some(t) = &b.trees[i] {
            b.flat(t, &mut flat, &mut seen);
        }
        for e in flat {
            if set[e] {
                continue;
            }
            set[e] = true;
            match b.eqs[e].fixed {
                Some(f) => val[e] = if f { E::T } else { E::F },
                None => {
                    val[e] = E::V(cnf.var());
                    // cfn-lint 1.64: only two Equals that each compare one parameter with a literal are kept apart
                    let one = |x: usize| b.eqs[x].params().count() == 1;
                    for p in b.eqs[e].params().filter(|_| one(e)) {
                        for &o in &order {
                            if one(o) && b.eqs[o].params().any(|q| q == p) {
                                cnf.assert(&E::Not(Box::new(E::And(vec![val[e].clone(), val[o].clone()]))));
                            }
                        }
                    }
                }
            }
            order.push(e);
        }
    }
    let mut left: Vec<(String, Vec<String>)> = allowed.iter().map(|(p, v)| (hk_ref(p), v.clone())).collect();
    if !left.is_empty() {
        for &e in &order {
            let params: Vec<String> = b.eqs[e].params().cloned().collect();
            for p in params {
                let Some(l) = left.iter_mut().find(|(h, _)| *h == p) else { continue };
                for s in b.eqs[e].sides.iter().filter_map(|s| s.as_ref().ok()) {
                    match l.1.iter().position(|x| x == s) {
                        Some(k) => drop(l.1.remove(k)),
                        None => val[e] = E::F,
                    }
                }
            }
        }
        for (h, l) in &left {
            if l.is_empty() {
                let terms: Vec<E> = order.iter().filter(|&&e| b.eqs[e].params().any(|q| q == h)).map(|&e| E::Not(Box::new(val[e].clone()))).collect();
                if !terms.is_empty() {
                    cnf.assert(&E::Not(Box::new(E::And(terms))));
                }
            }
        }
    }
    // cfn-lint 1.64 `_add_find_in_map_constraints`: the Equals that depend on one `Ref`, at least one of them through
    // a `Fn::FindInMap` keyed by it, are related by the values of the `Ref` that make each true
    let mut by_ref: Vec<(String, RefMembers)> = Vec::new();
    for &e in &order {
        for (h, vs, via) in &b.eqs[e].trues {
            let m = (val[e].clone(), vs.clone(), *via);
            match by_ref.iter_mut().find(|(r, _)| r == h) {
                Some((_, ms)) => ms.push(m),
                None => by_ref.push((h.clone(), vec![m])),
            }
        }
    }
    let not = |x: &E| E::Not(Box::new(x.clone()));
    for (_, ms) in &by_ref {
        for (v, vs, via) in ms {
            if *via && vs.is_empty() {
                cnf.assert(&not(v));
            }
        }
        for i in 0..ms.len() {
            for j in i + 1..ms.len() {
                let ((va, sa, ma), (vb, sb, mb)) = (&ms[i], &ms[j]);
                if !(*ma || *mb) {
                    continue;
                }
                if !sa.iter().any(|x| sb.contains(x)) {
                    cnf.assert(&E::Or(vec![not(va), not(vb)]));
                }
                if sa.iter().all(|x| sb.contains(x)) {
                    cnf.assert(&E::Or(vec![not(va), vb.clone()]));
                }
                if sb.iter().all(|x| sa.contains(x)) {
                    cnf.assert(&E::Or(vec![not(vb), va.clone()]));
                }
            }
        }
    }
    let mut sym = vec![0i32; n];
    for &i in &built {
        sym[i] = cnf.var();
    }
    for &i in &built {
        if let Some(t) = &b.trees[i] {
            let e = texpr(t, &val, &sym);
            cnf.equiv(sym[i], &e);
        }
    }
    let names = built.iter().map(|&i| (b.names[i].clone(), sym[i])).collect();
    let compares = |e: &TEq, h: &str| -> Option<String> {
        match &e.sides {
            [Err(x), Ok(l)] | [Ok(l), Err(x)] if x == h => Some(l.clone()),
            _ => None,
        }
    };
    let (region, partition) = (hk_ref("AWS::Region"), hk_ref("AWS::Partition"));
    let mut pseudo = Vec::new();
    for &i in &built {
        let mut flat = Vec::new();
        let mut seen = vec![false; n];
        seen[i] = true;
        if let Some(t) = &b.trees[i] {
            b.flat(t, &mut flat, &mut seen);
        }
        let mut list = Vec::new();
        for e in flat {
            let (r, p) = (compares(&b.eqs[e], &region), compares(&b.eqs[e], &partition));
            if r.is_some() || p.is_some() {
                let lit = match &val[e] {
                    E::V(v) => *v,
                    E::T => 1,
                    _ => -1,
                };
                list.push((lit, r, p));
            }
        }
        pseudo.push((b.names[i].clone(), list));
    }
    Some(Tpl { cnf, names, pseudo })
}

impl Tpl {
    fn get(&self, name: &str) -> Option<i32> {
        self.names.iter().find(|(n, _)| n == name).map(|(_, s)| *s)
    }

    /// `check_implies`: whether `target` holds whenever every condition of `scenario` has its value.
    pub fn implies(&self, scenario: &[(String, bool)], target: &str) -> bool {
        if scenario.iter().any(|(n, v)| n == target && !v) {
            return false;
        }
        let Some(mut lits) = scenario.iter().map(|(n, v)| self.get(n).map(|s| if *v { s } else { -s })).collect::<Option<Vec<i32>>>() else { return true };
        let Some(t) = self.get(target) else { return true };
        lits.push(-t);
        !self.cnf.sat(&lits)
    }

    /// `is_always_true`.
    pub fn always_true(&self, name: &str) -> bool {
        self.get(name).is_some() && self.implies(&[], name)
    }

    /// `build_scenerios_on_region`: the values `name` can take in `region` (`[True, False]` for a condition that is
    /// not built or reads neither `AWS::Region` nor `AWS::Partition`).
    pub fn on_region(&self, name: &str, region: &str, partition: &str) -> Vec<bool> {
        let (Some(sym), Some((_, list))) = (self.get(name), self.pseudo.iter().find(|(n, _)| n == name)) else { return vec![true, false] };
        if list.is_empty() {
            return vec![true, false];
        }
        let mut lits = Vec::new();
        let mut never = false;
        for (lit, r, p) in list {
            for (lit_is, want) in [(r, region), (p, partition)] {
                let Some(v) = lit_is else { continue };
                let l = if v == want { *lit } else { -*lit };
                match l {
                    1 => {}
                    -1 => never = true,
                    l => lits.push(l),
                }
            }
        }
        if never {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (v, l) in [(true, sym), (false, -sym)] {
            let mut a = lits.clone();
            a.push(l);
            if self.cnf.sat(&a) {
                out.push(v);
            }
        }
        out
    }

    /// `build_scenarios`' test of one assignment: whether the pins hold together (`None`: a name not built, where
    /// cfn-lint's `self._conditions[name]` raises `KeyError` and yields nothing).
    pub fn sat(&self, pins: &[(String, bool)]) -> Option<bool> {
        let lits = pins.iter().map(|(n, v)| self.get(n).map(|s| if *v { s } else { -s })).collect::<Option<Vec<i32>>>()?;
        Some(self.cnf.sat(&lits))
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Context: `cfnlint.context.conditions.Conditions`

pub struct Context {
    cnf: Cnf,
    names: Vec<(String, i32)>,
}

/// An Equals of the context: its hash, `left.instance` when a string, `right.hash` when a mapping.
struct CEq {
    key: String,
    left: Option<String>,
    right: Option<String>,
    /// `_find_in_map_true_values`: the `Ref` a `Fn::FindInMap` right side is keyed by and the values that make it true
    fim: Option<(String, Vec<String>)>,
}

/// `equals_string` (cfn-lint 1.63): what CloudFormation compares in `Fn::Equals`; a boolean is `true`/`false`.
fn equals_string(n: &Node) -> Option<String> {
    match py(n) {
        Py::Bool(b) => Some(if b { "true" } else { "false" }.into()),
        _ => py_text(n),
    }
}

/// A mapping cfn-lint 1.63 reads as written (`_is_literal_map`): no `Fn::Transform`, every key a string.
fn literal_map(n: &Node) -> bool {
    n.is_map() && n.entries().iter().all(|(k, _)| matches!(py(k), Py::Str(s) if s != "Fn::Transform"))
}

/// `_find_in_map_true_values`: for a `Fn::FindInMap` with one key a `Ref` and the other static, the `Ref`'s hash and
/// the `Ref` values whose lookup returns `value`.
fn find_in_map_true(args: &Node, mappings: Option<&Node>, value: &str) -> Option<(String, Vec<String>)> {
    let mappings = mappings.filter(|m| m.is_map())?;
    if last(mappings, "Fn::Transform").is_some() || !args.is_seq() {
        return None;
    }
    let [map_name, top, second] = args.items() else { return None };
    let Py::Str(map_name) = py(map_name) else { return None };
    let mapping = last(mappings, &map_name).filter(|m| literal_map(m))?;
    let ref_name = |n: &Node| match is_function(n) {
        Some((k, v)) if k == "Ref" => if let Py::Str(s) = py(v) { Some(s.into_owned()) } else { None },
        _ => None,
    };
    let mut lookups: Vec<(String, &Node)> = Vec::new();
    let r = if let (Some(r), Py::Str(second)) = (ref_name(top), py(second)) {
        for k in keys(mapping) {
            let entry = last(mapping, &k)?;
            if !literal_map(entry) {
                return None;
            }
            if let Some(v) = last(entry, &second) {
                lookups.push((k, v));
            }
        }
        r
    } else if let (Some(r), Py::Str(top)) = (ref_name(second), py(top)) {
        let entry = last(mapping, &top).filter(|e| literal_map(e))?;
        for k in keys(entry) {
            lookups.push((k.clone(), last(entry, &k)?));
        }
        r
    } else {
        return None;
    };
    let mut out = Vec::new();
    for (k, v) in lookups {
        let Py::Str(v) = py(v) else { return None };
        if v == value {
            out.push(k);
        }
    }
    Some((hk_ref(&r), out))
}

/// `_sorted` (the `cmp_to_key` order the context sorts an Equals by).
fn cmp(a: &Node, b: &Node) -> i32 {
    if a.is_map() && b.is_map() {
        return match (is_function(a), is_function(b)) {
            (None, Some(_)) => 1,
            (Some(_), None) => -1,
            (None, None) => 0,
            (Some((ak, av)), Some((bk, bv))) => match (ak.as_str(), py(av), bk.as_str(), py(bv)) {
                ("Ref", Py::Str(x), "Ref", Py::Str(y)) => if x <= y { -1 } else { 1 },
                _ => if ak <= bk { -1 } else { 1 },
            },
        };
    }
    let text = |n: &Node| if n.is_map() || n.is_seq() { py(n).repr() } else { py_text(n).unwrap_or_default() };
    if text(a) <= text(b) { -1 } else { 1 }
}

struct CBuild {
    cnf: Cnf,
    syms: HashMap<String, i32>,
    eqs: Vec<(CEq, i32)>,
}

impl CBuild {
    fn sym(&mut self, name: &str) -> i32 {
        if let Some(&s) = self.syms.get(name) {
            return s;
        }
        let s = self.cnf.var();
        self.syms.insert(name.to_string(), s);
        s
    }

    fn eq_var(&mut self, e: CEq) -> i32 {
        if let Some((_, v)) = self.eqs.iter().find(|(x, _)| x.key == e.key) {
            return *v;
        }
        let v = self.cnf.var();
        self.eqs.push((e, v));
        v
    }

    /// `Condition.create_from_instance`; `None` where it raises `ValueError` (the Equals met are put in `found`).
    fn node(&mut self, v: &Node, found: &mut Vec<CEq>, maps: Option<&Node>) -> Option<E> {
        let (k, args) = is_function(v)?;
        match k.as_str() {
            "Fn::And" | "Fn::Or" | "Fn::Not" | "Fn::Equals" if !args.is_seq() => None,
            "Fn::Equals" => {
                let [a, b] = args.items() else { return None };
                if [a, b].iter().any(|n| n.is_seq() || matches!(py(n), Py::Date(..) | Py::DateTime(_))) {
                    return None;
                }
                let (a, b) = if cmp(b, a) < 0 { (b, a) } else { (a, b) };
                let key = format!("[{},{}]", hk(a), hk(b));
                let left = (!a.is_map() && !matches!(py(a), Py::None)).then(|| equals_string(a).unwrap_or_default());
                // cfn-lint 1.63 folds a static Fn::Equals (two scalars, compared as `equals_string`) to a constant
                if let (Some(l), false, false) = (&left, b.is_map(), matches!(py(b), Py::None)) {
                    return Some(if *l == equals_string(b).unwrap_or_default() { E::T } else { E::F });
                }
                let right = b.is_map().then(|| hk(b));
                let fim = match (&left, is_function(b)) {
                    (Some(l), Some((k, args))) if k == "Fn::FindInMap" && matches!(py(a), Py::Str(_)) => find_in_map_true(args, maps, l),
                    _ => None,
                };
                found.push(CEq { key: key.clone(), left: left.clone(), right: right.clone(), fim: fim.clone() });
                Some(E::V(self.eq_var(CEq { key, left, right, fim })))
            }
            "Fn::And" | "Fn::Or" | "Fn::Not" => {
                let mut cs = Vec::new();
                for c in args.items() {
                    cs.push(self.node(c, found, maps)?);
                }
                match k.as_str() {
                    "Fn::And" => Some(E::And(cs)),
                    "Fn::Or" => Some(E::Or(cs)),
                    _ if cs.len() == 1 => cs.pop().map(|c| E::Not(Box::new(c))),
                    _ => None,
                }
            }
            "Condition" => {
                let Py::Str(name) = py(args) else { return None };
                Some(E::V(self.sym(&name)))
            }
            _ => None,
        }
    }
}

/// An Equals of one reference: its variable and the values of the reference that make it true.
type Member = (i32, Vec<String>);

/// `Conditions.create_from_instance` of the context for the condition `names` (none where cfn-lint's context starts
/// empty) and the parameters' `allowed_values` (`None`: not a list, not ported).
fn build_context(template: &Node, names: &[String], allowed: Option<&CtxAllowed>) -> Option<Context> {
    let allowed = allowed?;
    let mut b = CBuild { cnf: Cnf::new(), syms: HashMap::new(), eqs: Vec::new() };
    let conds = template.get("Conditions").filter(|c| c.is_map());
    let maps = template.get("Mappings");
    let mut distinct: Vec<CEq> = Vec::new();
    let mut out = Vec::new();
    for name in names {
        let s = b.sym(name);
        out.push((name.clone(), s));
    }
    for (name, s) in &out {
        let mut found = Vec::new();
        let e = match conds.and_then(|c| last(c, name)).and_then(|v| b.node(v, &mut found, maps)) {
            Some(e) => e,
            None => {
                found.clear();
                E::V(b.eq_var(CEq { key: "[None,None]".into(), left: None, right: None, fim: None }))
            }
        };
        b.cnf.equiv(*s, &e);
        for f in found {
            if !distinct.iter().any(|d| d.key == f.key) {
                distinct.push(f);
            }
        }
    }
    // cfn-lint 1.63 `_add_value_constraints`: the Fn::Equals that compare one single-valued reference with strings
    // (and a Fn::FindInMap keyed by a `Ref`, through that `Ref`) are constrained together: the values that make the
    // same Equals true share one variable, at most one is true, at least one for a parameter with AllowedValues
    let var = |b: &CBuild, key: &str| b.eqs.iter().find(|(x, _)| x.key == key).map_or(1, |(_, v)| *v);
    let mut by_ref: Vec<(String, Vec<Member>)> = Vec::new();
    for x in &distinct {
        let (Some(l), Some(r)) = (&x.left, &x.right) else { continue };
        let v = var(&b, &x.key);
        let mut entries = vec![(r.clone(), vec![l.clone()])];
        if let Some(f) = &x.fim {
            entries.push(f.clone());
        }
        for (h, values) in entries {
            match by_ref.iter_mut().find(|(r, _)| *r == h) {
                Some((_, m)) => m.push((v, values)),
                None => by_ref.push((h, vec![(v, values)])),
            }
        }
    }
    for (h, members) in by_ref {
        let allowed: Option<Vec<String>> = allowed
            .iter()
            .rev()
            .find(|(p, _)| hk_ref(p) == h)
            .and_then(|(_, vs)| vs.iter().cloned().collect::<Option<Vec<String>>>())
            .filter(|vs| !vs.is_empty());
        let mut domain: Vec<String> = match &allowed {
            Some(vs) => vs.clone(),
            None => members.iter().flat_map(|(_, vs)| vs.iter().cloned()).collect(),
        };
        domain.sort();
        domain.dedup();
        let mut classes: Vec<Vec<usize>> = Vec::new();
        for value in &domain {
            let sig: Vec<usize> = (0..members.len()).filter(|&n| members[n].1.contains(value)).collect();
            if !classes.contains(&sig) {
                classes.push(sig);
            }
        }
        let cvars: Vec<i32> = classes.iter().map(|_| b.cnf.var()).collect();
        for i in 0..cvars.len() {
            for j in 0..i {
                b.cnf.clause(vec![-cvars[i], -cvars[j]]);
            }
        }
        if allowed.is_some() {
            b.cnf.clause(cvars.clone());
        }
        for (n, (e, _)) in members.iter().enumerate() {
            let own: Vec<E> = classes.iter().zip(&cvars).filter(|(sig, _)| sig.contains(&n)).map(|(_, v)| E::V(*v)).collect();
            b.cnf.equiv(*e, &E::Or(own));
        }
    }
    Some(Context { cnf: b.cnf, names: out })
}

impl Context {
    /// `_is_satisfiable`: whether the pins (on the context's conditions; others are not pinned) hold together.
    pub fn sat(&self, pins: &[(String, bool)]) -> bool {
        let lits: Vec<i32> = pins.iter().filter_map(|(n, v)| self.names.iter().find(|(m, _)| m == n).map(|(_, s)| if *v { *s } else { -*s })).collect();
        self.cnf.sat(&lits)
    }
}

thread_local! {
    static STATE: RefCell<(Option<Tpl>, Option<Context>)> = const { RefCell::new((None, None)) };
}

/// Build both solvers for a template (called once per template, so nothing carries over to the next one).
pub fn prepare(template: &Node, allowed: &[(String, Vec<String>)], context_names: Option<&[String]>, context_allowed: Option<&CtxAllowed>) {
    let tpl = build_tpl(template, allowed);
    let ctx = context_names.and_then(|n| build_context(template, n, context_allowed));
    STATE.with(|s| *s.borrow_mut() = (tpl, ctx));
}

/// `Conditions.check_implies` (`None`: not ported for this template).
pub fn implies(scenario: &[(String, bool)], target: &str) -> Option<bool> {
    STATE.with(|s| s.borrow().0.as_ref().map(|t| t.implies(scenario, target)))
}

/// `Conditions.is_always_true`.
pub fn always_true(name: &str) -> Option<bool> {
    STATE.with(|s| s.borrow().0.as_ref().map(|t| t.always_true(name)))
}

/// `Conditions.build_scenarios` for one assignment (template solver: two literals are constants).
pub fn tpl_sat(pins: &[(String, bool)]) -> Option<bool> {
    STATE.with(|s| s.borrow().0.as_ref().and_then(|t| t.sat(pins)))
}

/// `Conditions.build_scenerios_on_region` (`None`: the template solver is not ported).
pub fn on_region(name: &str, region: &str) -> Option<Vec<bool>> {
    let partition = crate::resolve::partition_of(region);
    STATE.with(|s| s.borrow().0.as_ref().map(|t| t.on_region(name, region, partition)))
}

/// Whether `name` is one of the conditions `cfnlint.conditions.Conditions` built (`None`: not ported).
pub fn built(name: &str) -> Option<bool> {
    STATE.with(|s| s.borrow().0.as_ref().map(|t| t.get(name).is_some()))
}

/// The context's `_is_satisfiable` for the pins.
pub fn context_sat(pins: &[(String, bool)]) -> Option<bool> {
    STATE.with(|s| s.borrow().1.as_ref().map(|c| c.sat(pins)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpll_finds_and_refutes() {
        let mut c = Cnf::new();
        let (a, b) = (c.var(), c.var());
        let or = E::Or(vec![E::V(a), E::V(b)]);
        c.assert(&or);
        c.clause(vec![-a, -b]);
        assert!(c.sat(&[]));
        assert!(c.sat(&[-a]));
        assert!(!c.sat(&[-a, -b]));
        assert!(!c.sat(&[a, b]));
    }

    /// Against every assignment, on small random formulas (a linear congruential generator, so the same each time).
    #[test]
    fn dpll_agrees_with_every_assignment() {
        let mut x = 7u64;
        let mut roll = |m: u64| { x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407); (x >> 33) % m };
        let mut seen = [0usize; 2];
        for _ in 0..4000 {
            let n = 3 + roll(7) as usize;
            let clauses = n + roll(3 * n as u64) as usize;
            let mut lit = || { let v = 2 + roll(n as u64 - 1) as i32; if roll(2) == 0 { v } else { -v } };
            let mut c = Cnf { n: n as u32, ..Cnf::default() };
            (0..clauses).for_each(|i| c.clause((0..2 + i % 2).map(|_| lit()).collect()));
            let assume = [lit(), lit()];
            let holds = |bits: u32, l: i32| (bits >> l.unsigned_abs() & 1 == 1) == (l > 0);
            let want = !c.empty && (0..1u32 << (n + 1)).any(|b| holds(b, 1) && assume.iter().all(|&l| holds(b, l)) && c.clauses.iter().all(|c| c.iter().any(|&l| holds(b, l))));
            assert_eq!(c.sat(&assume), want, "{:?} {assume:?}", c.clauses);
            seen[usize::from(want)] += 1;
        }
        assert!(seen.iter().all(|n| *n > 400), "{seen:?}");
    }

    /// A contradiction the search meets last, under sixty free pairs before it.
    #[test]
    fn dpll_does_not_try_unrelated_variables() {
        let mut c = Cnf::new();
        for _ in 0..60 {
            let (a, b) = (c.var(), c.var());
            c.clause(vec![a, b]);
        }
        let (p, q, r) = (c.var(), c.var(), c.var());
        for s in 0..8 {
            c.clause([p, q, r].iter().enumerate().map(|(i, v)| if s >> i & 1 == 0 { *v } else { -v }).collect());
        }
        assert!(!c.sat(&[]));
    }

    #[test]
    fn json_sort_key_escapes_like_python() {
        let mut s = String::new();
        json_str("é\"\n", &mut s);
        assert_eq!(s, "\"\\u00e9\\\"\\n\"");
    }
}
