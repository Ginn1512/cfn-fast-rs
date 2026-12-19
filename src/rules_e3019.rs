//! E3019 `PrimaryIdentifiers` (rules/resources/PrimaryIdentifiers.py of cfn-lint 1.61.0): two resources of a type
//! must not share the values of the type's primary identifier. The message prints `seen.resources!r`, a Python set,
//! so the line order inside `{...}` follows `hash(str)` of the run: [`crate::pyhash`] gives it for the seed of
//! `--python-hash-seed` (0 by default, the output of `PYTHONHASHSEED=0 cfn-lint`).
//!
//! Silent (`None`) where the original raises (the rule then reports E0002 and loses every match), where its condition
//! solver is not ported here, and on templates the other plain rules also skip (SAM, merge keys, rule configuration).
use crate::load::{Kind, Node};
use crate::pyhash::PySet;
use crate::rules::Finding;
use crate::schema::{Py, equal, py};

pub const PROVEN: &[&str] = &["E3019"];

type Pins = Vec<(String, bool)>;

fn truthy(n: &Node) -> bool {
    match py(n) {
        Py::None | Py::Bool(false) | Py::Int(0) => false,
        Py::Float(f) => f != 0.0,
        Py::Str(s) => !s.is_empty(),
        Py::List(l) => !l.is_empty(),
        Py::Dict(d) => !d.is_empty(),
        _ => true,
    }
}

fn mentions(n: &Node, word: &str) -> bool {
    match &n.kind {
        Kind::Scalar { .. } => n.as_str().is_some_and(|s| s.contains(word)),
        Kind::Seq(s) => s.iter().any(|x| mentions(x, word)),
        Kind::Map(m) => m.iter().any(|(k, v)| mentions(k, word) || mentions(v, word)),
    }
}

fn has_key(n: &Node, key: &str) -> bool {
    match &n.kind {
        Kind::Scalar { .. } => false,
        Kind::Seq(s) => s.iter().any(|x| has_key(x, key)),
        Kind::Map(m) => m.iter().any(|(k, v)| k.as_str() == Some(key) || has_key(v, key)),
    }
}

/// The only entry of a one-key mapping.
fn single(n: &Node) -> Option<&(Node, Node)> {
    match &n.kind {
        Kind::Map(m) if m.len() == 1 => m.first(),
        _ => None,
    }
}

fn is_if(n: &Node) -> Option<&Node> {
    single(n).filter(|(k, _)| k.as_str() == Some("Fn::If")).map(|(_, v)| v)
}

/// `len(v)`, `v[0]` and `v[1:]` of an `Fn::If` value: `Err` where Python raises (no length; a mapping indexed by 0).
fn if_parts(v: &Node) -> Result<Option<(String, Vec<Node>)>, ()> {
    match &v.kind {
        Kind::Seq(items) if items.len() == 3 => match items[0].as_str() {
            Some(c) => Ok(Some((c.to_string(), items[1..].to_vec()))),
            // `con.add(v[0])`: a mapping or a list is unhashable
            None if items[0].is_map() || items[0].is_seq() => {
                RAISED.with(|r| *r.borrow_mut() = Some(format!("unhashable type: '{}'", if items[0].is_seq() { "list_node" } else { "dict_node" })));
                Err(())
            }
            // a number, a bool or a null is a name no condition has: no scenario
            None => Ok(Some((format!("\0{}", py(&items[0]).repr()), items[1..].to_vec()))),
        },
        Kind::Seq(_) => Ok(None),
        Kind::Map(m) if m.len() == 3 => Err(()),
        Kind::Map(_) => Ok(None),
        Kind::Scalar { .. } => match v.as_str() {
            // a string of three characters: `v[0]` is a character, the branches are characters
            Some(s) if s.chars().count() == 3 => Err(()),
            Some(_) => Ok(None),
            // `len(if_values)` (Linux lot 3022 lo/007095: `Fn::If: null`)
            None => {
                RAISED.with(|r| *r.borrow_mut() = Some(format!("object of type '{}' has no len()", crate::rules_solo::type_name(v))));
                Err(())
            }
        },
    }
}

/// `len(if_values) == 3 and isinstance(if_values[0], str)` of `get_value`: a condition that is not a string keeps the
/// value as it is (pc-205 lo/000819 `Fn::If: [[], …]`), a string of three characters is indexed by character
fn value_if_parts(v: &Node) -> Result<Option<(String, Vec<Node>)>, ()> {
    match &v.kind {
        Kind::Seq(items) if items.len() == 3 => Ok(items[0].as_str().map(|c| (c.to_string(), items[1..].to_vec()))),
        Kind::Scalar { .. } if v.as_str().is_some_and(|s| s.chars().count() == 3) => {
            let ch: Vec<Node> = v.as_str().unwrap_or_default().chars().map(|c| Node { kind: Kind::Scalar { value: c.to_string(), plain: false }, start: v.start, end: v.end }).collect();
            Ok(ch[0].as_str().map(|c| (c.to_string(), ch[1..].to_vec())))
        }
        _ => if_parts(v),
    }
}

thread_local! {
    /// Set where [`sat`] cannot tell (the solvers may differ): no exception in cfn-lint, only matches unknown here.
    static UNSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The message of the last `TypeError` `if_parts` met, for the E0002 of a rule that raised.
    static RAISED: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// `get_conditions_from_property`.
pub(crate) fn property_conditions(v: &Node) -> PySet {
    let mut out = PySet::new();
    if let Some(f) = is_if(v) {
        if let Kind::Seq(items) = &f.kind
            && items.len() == 3
            && let Some(c) = items[0].as_str()
        {
            out.add(c);
            out = out.union(&property_conditions(&items[1]));
            out = out.union(&property_conditions(&items[2]));
        }
    } else if let Kind::Seq(items) = &v.kind {
        for x in items {
            out = out.union(&property_conditions(x));
        }
    }
    out
}

/// The condition names of `get_conditions_scenarios_from_object`, in the order of `list(con)`.
fn object_conditions(o: &Node) -> Result<Vec<String>, ()> {
    let mut con = PySet::new();
    let objs: Vec<&Node> = match &o.kind {
        Kind::Map(_) => vec![o],
        Kind::Seq(items) => items.iter().collect(),
        Kind::Scalar { .. } => Vec::new(),
    };
    for obj in objs {
        let Kind::Map(m) = &obj.kind else { continue };
        for (k, v) in m {
            if m.len() == 1 && k.as_str() == Some("Fn::If")
                && let Some((c, rest)) = if_parts(v)?
            {
                {
                    con.add(&c);
                    for r in rest.iter().filter(|r| r.is_map()) {
                        for (sk, sv) in r.entries() {
                            if sk.as_str() == Some("Fn::If") {
                                let one = Node { kind: Kind::Map(vec![(sk.clone(), sv.clone())]), start: r.start, end: r.end };
                                con = con.union(&property_conditions(&one));
                            }
                        }
                    }
                    continue;
                }
            }
            con = con.union(&property_conditions(v));
        }
    }
    Ok(con.iter().map(str::to_string).collect())
}

/// `get_value` of `get_value_from_scenario` (`Ok(None)`: the value is removed).
fn get_value(v: &Node, sc: &[(String, bool)]) -> Result<Option<Node>, ()> {
    match &v.kind {
        Kind::Seq(items) => {
            let mut out = Vec::new();
            for x in items {
                if let Some(n) = get_value(x, sc)? {
                    out.push(n);
                }
            }
            Ok(Some(Node { kind: Kind::Seq(out), start: v.start, end: v.end }))
        }
        Kind::Map(_) => match single(v) {
            Some((k, f)) if k.as_str() == Some("Fn::If") => {
                if let Some((c, rest)) = value_if_parts(f)?
                    && let Some((_, b)) = sc.iter().find(|(n, _)| *n == c)
                {
                    return get_value(&rest[if *b { 0 } else { 1 }], sc);
                }
                Ok(Some(v.clone()))
            }
            Some((k, r)) if k.as_str() == Some("Ref") && r.as_str() == Some("AWS::NoValue") => Ok(None),
            _ => Ok(Some(v.clone())),
        },
        // a null is `None` to the caller, which drops it (Linux lot 3023 lo/000012: a null in `AttributeDefinitions`)
        Kind::Scalar { .. } if matches!(py(v), Py::None) => Ok(None),
        Kind::Scalar { .. } => Ok(Some(v.clone())),
    }
}

/// `get_value_from_scenario`.
fn from_scenario(o: &Node, sc: &[(String, bool)]) -> Result<Node, ()> {
    match &o.kind {
        Kind::Map(m) => {
            if is_if(o).is_some_and(truthy) {
                return Ok(get_value(o, sc)?.unwrap_or(Node { kind: Kind::Map(Vec::new()), start: o.start, end: o.end }));
            }
            let mut out = Vec::new();
            for (k, v) in m {
                if let Some(n) = get_value(v, sc)? {
                    out.push((k.clone(), n));
                }
            }
            Ok(Node { kind: Kind::Map(out), start: o.start, end: o.end })
        }
        Kind::Seq(_) => Ok(get_value(o, sc)?.unwrap_or_else(|| o.clone())),
        Kind::Scalar { .. } => Ok(o.clone()),
    }
}

/// The solver of `cfnlint.conditions.Conditions` (`satisfiable` of the CNF with every pin): exact through
/// `check_implies` when a pin is False; with every pin True, unsatisfiable where the looser context solver says so,
/// satisfiable where some other condition can be False beside them; `None` (unknown) otherwise.
fn sat(pins: &[(String, bool)], names: &Names) -> Option<bool> {
    // a name `cfnlint.conditions.Conditions` did not build: `build_scenarios` reads `self._conditions[name]` on the first
    // product, the `KeyError` ends it before any yield (no scenario)
    for p in pins {
        if !crate::conditions::built(&p.0)? {
            return Some(false);
        }
    }
    if let Some(i) = pins.iter().position(|p| !p.1) {
        let rest: Pins = pins.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, p)| p.clone()).collect();
        return crate::rules_resources::implies(&rest, &pins[i].0).map(|b| !b);
    }
    if crate::rules_resources::satisfiable(pins) == Some(false) {
        return Some(false);
    }
    for c in names.0.iter().filter(|c| !pins.iter().any(|p| p.0 == **c)) {
        if !crate::rules_resources::implies(pins, c)? {
            return Some(true);
        }
    }
    // no witness: the context solver's answer, where the template has none of what sets the two solvers apart
    let r = names.1.then(|| crate::rules_resources::satisfiable(pins)).flatten();
    if r.is_none() {
        UNSURE.with(|u| u.set(true));
    }
    r
}

/// The template's condition names, and whether its Equals are all `Ref`-against-string pairs with no `AllowedValues`
/// left out or covered (where the context solver and that of `cfnlint.conditions` agree on an all-True scenario).
type Names = (Vec<String>, bool);

fn equals_plain(n: &Node, pairs: &mut Vec<(String, String)>) -> bool {
    match &n.kind {
        Kind::Scalar { .. } => true,
        Kind::Seq(s) => s.iter().all(|x| equals_plain(x, pairs)),
        Kind::Map(m) => m.iter().all(|(k, v)| {
            if k.as_str() != Some("Fn::Equals") {
                return equals_plain(v, pairs);
            }
            let side = |x: &Node| match single(x) {
                Some((rk, rv)) if rk.as_str() == Some("Ref") => rv.as_str().map(|r| (true, r.to_string())),
                None if matches!(x.kind, Kind::Scalar { .. }) => x.as_str().map(|l| (false, l.to_string())),
                _ => None,
            };
            match v.items() {
                [a, b] => match (side(a), side(b)) {
                    (Some((true, r)), Some((false, l))) | (Some((false, l)), Some((true, r))) => {
                        pairs.push((r, l));
                        true
                    }
                    _ => false,
                },
                _ => false,
            }
        }),
    }
}

fn names_of(t: &Node) -> Option<Names> {
    // `Conditions._init_conditions` reads only a mapping: any other `Conditions` builds none (pc-3118 lo/009063
    // `Conditions: []`)
    let names = crate::rules_resources::conditions().or_else(|| t.get("Conditions").is_some_and(|c| !c.is_map()).then(Vec::new))?;
    let mut pairs = Vec::new();
    let mut trust = t.get("Conditions").is_none_or(|c| equals_plain(c, &mut pairs));
    for (p, _) in &pairs {
        let allowed = t.get("Parameters").and_then(|ps| ps.get(p)).and_then(|d| d.get("AllowedValues"));
        if let Some(a) = allowed {
            let list: Vec<String> = a.items().iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
            let used: Vec<&String> = pairs.iter().filter(|(q, _)| q == p).map(|(_, l)| l).collect();
            trust &= a.is_seq() && list.len() == a.items().len() && used.iter().all(|l| list.contains(l)) && !list.iter().all(|v| used.contains(&v));
        }
    }
    Some((names, trust))
}

/// `build_scenarios(conditions)` (region None): the scenarios it yields. Pins are names set to one value; `free`
/// names go through every product, True first.
fn build_scenarios(pins: &[(String, bool)], free: &[String], names: &Names) -> Option<Vec<Pins>> {
    if pins.is_empty() && free.is_empty() {
        return Some(Vec::new());
    }
    // a name that is not a condition of the template: `KeyError` on the first product, nothing yielded
    if pins.iter().map(|p| &p.0).chain(free).any(|n| !names.0.contains(n)) {
        return Some(Vec::new());
    }
    // cfn-lint 1.64: past the 128 scenarios, a condition that can only have one value (with the pins) is fixed first
    let mut fixed: Pins = Vec::new();
    let mut free: Vec<String> = free.to_vec();
    if free.len() > 7 {
        let mut left = Vec::new();
        for n in free {
            let can = |v: bool| -> Option<bool> {
                let mut p: Pins = pins.to_vec();
                p.push((n.clone(), v));
                sat(&p, names)
            };
            match (can(true)?, can(false)?) {
                (true, false) => fixed.push((n, true)),
                (false, true) => fixed.push((n, false)),
                _ => left.push(n),
            }
        }
        free = left;
    }
    if free.len() > 7 {
        return None;
    }
    let mut out = Vec::new();
    for idx in 0..1usize << free.len() {
        let params: Pins = free.iter().enumerate().map(|(i, n)| (n.clone(), idx >> (free.len() - 1 - i) & 1 == 0)).collect();
        let mut all: Pins = params.clone();
        for p in pins.iter().chain(&fixed) {
            match all.iter_mut().find(|q| q.0 == p.0) {
                Some(q) => q.1 = p.1,
                None => all.push(p.clone()),
            }
        }
        if sat(&all, names)? {
            out.push(all);
        }
    }
    Some(out)
}

/// `get_conditions_scenarios_from_object([o])` for another rule (E3733): the scenarios, `None` where not followed here.
pub(crate) fn scenarios_of(t: &Node, o: &Node) -> Option<Vec<Pins>> {
    let names = names_of(t)?;
    build_scenarios(&[], &object_conditions(o).ok()?, &names)
}

/// `get_object_without_conditions(obj, property_names)` for another rule (E3039): the object of each scenario, `None`
/// where the scenarios are not followed here.
pub(crate) fn objects_of(t: &Node, o: &Node) -> Option<Vec<Node>> {
    let names = names_of(t)?;
    Some(objects(o, &names)?.into_iter().map(|(_, n)| n).collect())
}

/// `get_object_without_conditions(properties)`: (scenario, object) pairs.
fn objects(props: &Node, names: &Names) -> Option<Vec<(Option<Pins>, Node)>> {
    if !props.is_map() && !props.is_seq() {
        return Some(vec![(None, props.clone())]);
    }
    let con = object_conditions(props).ok()?;
    let scenarios = build_scenarios(&[], &con, names)?;
    let mut out = Vec::new();
    if scenarios.is_empty() {
        if single(props).is_some_and(|(k, v)| k.as_str() == Some("Ref") && v.as_str() == Some("AWS::NoValue")) {
            return Some(out);
        }
        out.push((None, from_scenario(props, &[]).ok()?));
        return Some(out);
    }
    for sc in scenarios {
        if props.is_seq() {
            let mut list = Vec::new();
            for x in props.items() {
                let n = get_value(x, &sc).ok()?;
                if n.as_ref().is_some_and(truthy) {
                    list.extend(n);
                }
            }
            out.push((Some(sc), Node { kind: Kind::Seq(list), start: props.start, end: props.end }));
        } else {
            let o = from_scenario(props, &sc).ok()?;
            if truthy(&o) {
                out.push((Some(sc), o));
            }
        }
    }
    Some(out)
}

struct Seen<'a> {
    conditions: Pins,
    resources: PySet,
    instance: Py<'a>,
}

fn same_conditions(a: &Pins, b: &Pins) -> bool {
    a.len() == b.len() && a.iter().all(|p| b.contains(p))
}

/// `_validate_resource_type_uniqueness`: (resource name, instance, set of names) for each name of a set of two or more.
fn uniqueness<'a>(resources: &[(&'a str, &'a Node)], ids: &'a [String], names: &Names, objs: &'a mut Vec<Node>, raise: &mut Option<String>) -> Option<Vec<Seen<'a>>> {
    // first every object (they are kept alive in `objs`), then the comparisons
    let mut plan: Vec<(&'a str, Pins, usize)> = Vec::new();
    for (name, resource) in resources {
        let condition = resource.get("Condition").filter(|c| truthy(c));
        let empty = Node { kind: Kind::Map(Vec::new()), start: resource.start, end: resource.end };
        let props = resource.get("Properties").unwrap_or(&empty);
        RAISED.with(|r| r.borrow_mut().take());
        let Some(found) = objects(props, names) else {
            *raise = RAISED.with(|r| r.borrow_mut().take());
            return None;
        };
        for (scenario, object) in found {
            let mut conditions: Pins = scenario.clone().unwrap_or_default();
            if let Some(c) = condition {
                // `check_implies(scenario, condition)` starts with `scenarios.get(implies, True)`: a mapping or a list
                // there is unhashable (pc-205 lo/008155)
                if c.is_map() || c.is_seq() {
                    *raise = Some(format!("unhashable type: '{}'", if c.is_seq() { "list_node" } else { "dict_node" }));
                    return None;
                }
                let c = c.as_str()?;
                // `check_implies` is handed the {"Scenario", "Object"} pair: only `.get(implies, True)` bites
                if c == "Scenario" && scenario.is_none() || c == "Object" && !truthy(&object) {
                    continue;
                }
                // with conditions of both names `_build_cfn_implies` runs on the pair (else `KeyError`: implied)
                let has = |n: &str| names.0.iter().any(|x| x == n);
                if has("Scenario") && has("Object") && has(c) && !crate::rules_resources::implies(&[("Scenario".to_string(), scenario.is_some()), ("Object".to_string(), truthy(&object))], c)? {
                    continue;
                }
                match conditions.iter_mut().find(|p| p.0 == c) {
                    Some(p) => p.1 = true,
                    None => conditions.push((c.to_string(), true)),
                }
            }
            if !object.is_map() {
                continue;
            }
            if ids.iter().any(|id| object.get(id).is_none_or(|v| matches!(py(v), Py::None))) {
                continue;
            }
            objs.push(object);
            plan.push((name, conditions, objs.len() - 1));
        }
    }
    let objs: &'a Vec<Node> = objs;
    let mut seens: Vec<Seen<'a>> = Vec::new();
    for (name, conditions, at) in plan {
        let object = &objs[at];
        let instance = Py::Dict(ids.iter().map(|id| (Py::Str(id.as_str().into()), object.get(id).map(py).unwrap_or(Py::None))).collect());
        let mut found = false;
        for seen in seens.iter_mut() {
            if !equal(&seen.instance, &instance) {
                continue;
            }
            let mut merged = seen.conditions.clone();
            let mut clash = false;
            for p in &conditions {
                match merged.iter_mut().find(|q| q.0 == p.0) {
                    Some(q) if q.1 != p.1 => clash = true,
                    Some(_) => {}
                    None => merged.push(p.clone()),
                }
            }
            if clash {
                continue;
            }
            if merged.is_empty() {
                found = true;
                seen.resources.add(name);
            }
            if !build_scenarios(&merged, &[], names)?.is_empty() {
                seen.resources.add(name);
                if same_conditions(&conditions, &seen.conditions) {
                    found = true;
                }
            }
        }
        if !found {
            let mut resources = PySet::new();
            resources.add(name);
            seens.push(Seen { conditions, resources, instance });
        }
    }
    Some(seens)
}

/// `cfn.regions[0]`.
fn region(t: &Node) -> Option<String> {
    let cli = crate::providers::cli_regions();
    if let Some(r) = cli.first() {
        return Some(r.clone());
    }
    match t.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("regions")) {
        None => Some("us-east-1".to_string()),
        Some(l) if l.is_seq() && !l.items().is_empty() => l.items()[0].as_str().filter(|r| *r != "ALL_REGIONS").map(str::to_string).filter(|_| l.items().iter().all(|r| r.as_str().is_some_and(|r| r != "ALL_REGIONS"))),
        Some(_) => None,
    }
}

/// The primary identifiers checked for a type (`None`: the type is skipped).
fn primary_ids(region: &str, t: &str) -> Option<Vec<String>> {
    let (ids, read_only): (Vec<String>, Vec<String>) = if t == "AWS::CodeBuild::Project" {
        (vec!["/properties/Name".to_string()], Vec::new())
    } else if t == "AWS::DataZone::ProjectMembership" {
        // cfn-lint 1.64's exception: memberships keyed by domain, project and member
        (["/properties/DomainIdentifier", "/properties/ProjectIdentifier", "/properties/Member"].map(String::from).to_vec(), Vec::new())
    } else {
        let schema = crate::providers::schema_now(region, t)?;
        let strs = |k: &str| schema.get(k).map(|a| a.items().iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
        (strs("primaryIdentifier"), strs("readOnlyProperties"))
    };
    if ids.is_empty() || ids.iter().any(|id| read_only.contains(id)) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for id in ids.iter().map(|id| id.replace("/properties/", "")) {
        if id.contains('/') {
            return None;
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Some(out)
}

/// A resource that lists the rule in its own `Metadata: cfn-lint: config: ignore_checks` (no template mandatory prefix).
fn suppressed(t: &Node, resource: &Node) -> bool {
    let config = |n: &Node| n.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).cloned();
    if config(t).and_then(|c| c.get("mandatory_checks").cloned()).is_some_and(|m| m.items().iter().filter_map(Node::as_str).any(|p| "E3019".starts_with(p))) {
        return false;
    }
    resource.is_map() && crate::rules_misc::has_type(resource) && config(resource).and_then(|c| c.get("ignore_checks").cloned()).is_some_and(|l| l.items().iter().filter_map(Node::as_str).any(|x| x == "E3019"))
}

/// E3019 on the template the rules run on.
pub fn e3019(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    if t.get("Transform").is_some_and(|x| mentions(x, "AWS::Serverless")) || has_key(t, "<<") || crate::providers::rule_config_unported() {
        return Some(());
    }
    let section = t.get("Resources").filter(|r| r.is_map())?;
    let entries: Vec<&(Node, Node)> = section.entries().iter().filter(|(_, v)| v.is_map() && v.get("Type").is_some_and(|ty| !matches!(py(ty), Py::None))).collect();
    let mut types = PySet::new();
    for (_, v) in &entries {
        if let Some(ty) = v.get("Type").and_then(Node::as_str) {
            types.add(ty);
        }
    }
    let region = region(t)?;
    let names = names_of(t)?;
    let mut found = Vec::new();
    let mut unsure = false;
    for ty in types.iter() {
        let Some(ids) = primary_ids(&region, ty) else { continue };
        let mut resources: Vec<(&str, &Node)> = Vec::new();
        for (k, v) in section.entries() {
            if v.is_map() && v.get("Type").and_then(Node::as_str) == Some(ty) {
                let name = k.as_str()?;
                match resources.iter_mut().find(|r| r.0 == name) {
                    Some(r) => r.1 = v,
                    None => resources.push((name, v)),
                }
            }
        }
        let mut objs = Vec::new();
        let mut raise = None;
        UNSURE.with(|u| u.set(false));
        let Some(seens) = uniqueness(&resources, &ids, &names, &mut objs, &mut raise) else {
            // the rule raised: every match is lost, E0002 alone
            if let Some(m) = raise {
                out.push(crate::rules_solo::raised("E3019", m));
                return Some(());
            }
            // a type whose scenarios the solvers may judge apart raises nothing: a later type can still raise
            // (pc-3118 lo/005025: a `DBInstance` beside an `IAM::Role` whose `Condition` is `{"Fn::Sub": ...}`)
            if UNSURE.with(|u| u.get()) {
                unsure = true;
                continue;
            }
            return None;
        };
        for seen in seens {
            if seen.resources.len() < 2 {
                continue;
            }
            let message = format!("Primary identifiers {} should have unique values across the resources {}", seen.instance.repr(), seen.resources.repr());
            for name in seen.resources.iter() {
                let (key, resource) = section.entries().iter().rev().find(|(k, _)| k.as_str() == Some(name))?;
                if suppressed(t, resource) {
                    continue;
                }
                let props = resource.entry("Properties");
                let mut path = vec!["Resources".into(), crate::rules::seg_key(key), "Properties".into()];
                let mut at = props.map(|p| &p.0).unwrap_or(key);
                if ids.len() == 1 {
                    path.push(ids[0].as_str().into());
                    if let Some(e) = props.filter(|p| p.1.is_map()).and_then(|p| p.1.entry(&ids[0])) {
                        at = &e.0;
                    }
                }
                found.push(Finding { path: Some(path), parent: None, rule: "E3019", message: message.clone(), start: at.start, end: at.end });
            }
        }
    }
    if unsure {
        return None;
    }
    out.extend(found);
    Some(())
}

/// Run E3019 when it is on (`keep` of the caller filters the rest).
pub fn run(t: &Node, out: &mut Vec<Finding>) {
    let mut found = Vec::new();
    if e3019(t, &mut found).is_some() {
        // the runner drops a match equal to one before it (rule, position, message)
        let mut seen: Vec<(crate::load::Pos, String)> = Vec::new();
        for f in found {
            if !seen.contains(&(f.start, f.message.clone())) {
                seen.push((f.start, f.message.clone()));
                out.push(f);
            }
        }
    }
}
