//! Rules that are plain cfn-lint `CloudFormationLintRule` classes: they walk the template themselves in `match(self,
//! cfn)` and need neither the schema engine nor the resource schemas. W2501 is the first.
//!
//! When the original raises (a `Parameters` that is not a mapping, a parameter written as a number) it reports E0002
//! and none of the rule's matches; here the rule says nothing, which is the same for every other rule.
use crate::graph::{kstr, sval};
use crate::load::{Kind, Node, Pos, py_str};
use crate::pyre::Regex;
use crate::rules::Finding;
use crate::schema::{Py, py};
use std::cell::RefCell;

/// Rules proven on every yardstick.
pub const PROVEN: &[&str] = &["W2501", "E3007", "E5001", "E1032", "E3022", "E0002", "E3733", "E6103"];
/// Ported, reported only with `CFNRS_UNPROVEN`.
pub const UNPROVEN: &[&str] = &[];

fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

thread_local! {
    /// Set when the template is one the rules here do not follow: a SAM transform (the original sees the expanded
    /// template), a YAML merge key, or `configure_rules` this build does not apply.
    static OFF: RefCell<bool> = const { RefCell::new(false) };
}

fn mentions(n: &Node, word: &str) -> bool {
    match &n.kind {
        Kind::Scalar { value, .. } => value.contains(word),
        Kind::Seq(s) => s.iter().any(|v| mentions(v, word)),
        Kind::Map(m) => m.iter().any(|(k, v)| mentions(k, word) || mentions(v, word)),
    }
}

fn has_key(n: &Node, key: &str) -> bool {
    n.entries().iter().any(|(k, v)| matches!(&k.kind, Kind::Scalar { value, plain: true } if value == key) || has_key(v, key)) || n.items().iter().any(|v| has_key(v, key))
}

fn prepare(template: &Node) {
    // cfn-lint 1.64 lints a SAM template as written (no translator), so these rules read it like any other
    let off = has_key(template, "<<") || crate::providers::rule_config_unported();
    OFF.with(|o| *o.borrow_mut() = off);
}

/// A match at `Resources/<name>/...` is dropped when that resource lists the rule in its own `ignore_checks`
/// (unless the template makes the rule mandatory).
fn suppressed(t: &Node, rule: &str, resource: &Node) -> bool {
    let config = |n: &Node| -> Option<Node> { n.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).cloned() };
    let text = |n: &Node| n.as_str().map(str::to_string);
    if config(t).and_then(|c| c.get("mandatory_checks").cloned()).is_some_and(|m| m.items().iter().filter_map(text).any(|p| rule.starts_with(&p))) {
        return false;
    }
    resource.is_map() && crate::rules_misc::has_type(resource) && config(resource).and_then(|c| c.get("ignore_checks").cloned()).is_some_and(|l| l.items().iter().filter_map(text).any(|x| x == rule))
}

/// One step of a `search_deep_keys` path.
#[derive(Clone, Copy)]
enum Step<'t> {
    Key(&'t Node),
    Index(usize),
}

fn path_of(path: &[Step]) -> Vec<crate::rules::PathSeg> {
    path.iter().map(|s| match s {
        Step::Key(k) => crate::rules::seg_key(k),
        Step::Index(i) => (*i).into(),
    }).collect()
}

impl Step<'_> {
    fn text(&self) -> String {
        match self {
            Step::Key(k) => sval(k).map(str::to_string).unwrap_or_else(|| py_str(k)),
            Step::Index(i) => i.to_string(),
        }
    }
    fn is(&self, s: &str) -> bool {
        matches!(self, Step::Key(k) if kstr(k).is_some() && sval(k) == Some(s))
    }
}

/// cfn-lint's `search_deep_keys` on the template: `(path to the key, value)`; descends into found values too.
fn search<'t>(n: &'t Node, key: &str, path: &mut Vec<Step<'t>>, out: &mut Vec<(Vec<Step<'t>>, &'t Node)>) {
    for (k, v) in n.entries() {
        path.push(Step::Key(k));
        if sval(k) == Some(key) {
            out.push((path.clone(), v));
        }
        search(v, key, path, out);
        path.pop();
    }
    for (i, v) in n.items().iter().enumerate() {
        path.push(Step::Index(i));
        search(v, key, path, out);
        path.pop();
    }
}

fn join(path: &[Step]) -> String {
    path.iter().map(Step::text).collect::<Vec<_>>().join("/")
}

fn finding(rule: &'static str, key: &Node, message: String) -> Finding {
    Finding { path: None, parent: None, rule, message, start: key.start, end: key.end }
}

/// Python truthiness of a loaded scalar or container.
pub(crate) fn truthy(n: &Node) -> bool {
    match py(n) {
        Py::None => false,
        Py::Bool(b) => b,
        Py::Int(i) => i != 0,
        Py::Float(f) => f != 0.0,
        Py::Str(s) => !s.is_empty(),
        Py::List(l) => !l.is_empty(),
        Py::Dict(d) => !d.is_empty(),
        _ => true,
    }
}

/// W2501: password properties written in the clear, or fed by a parameter without NoEcho.
fn w2501(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    const PROPS: [&str; 9] = ["AccountPassword", "AdminPassword", "ADDomainJoinPassword", "CrossRealmTrustPrincipalPassword", "KdcAdminPassword", "Password", "DbPassword", "MasterUserPassword", "PasswordParam"];
    let dyn_ref = Regex::new("^.*{{(resolve:.+)}}.*$").ok()?;
    let dyn_ssm = Regex::new(r"^.*{{resolve:ssm:[a-zA-Z0-9_\.\-/]+(:\d+)?}}.*$").ok()?;
    let section = t.entry("Parameters");
    // `list(cfn.template.get("Parameters", {}).keys())` raises on anything but a mapping
    if section.is_some_and(|s| !s.1.is_map()) {
        return None;
    }
    let params: &[(Node, Node)] = section.map(|s| s.1.entries()).unwrap_or_default();
    let mut fix: Vec<(String, &'static str, &Node)> = Vec::new();
    let resources = t.entry("Resources");
    for prop in PROPS {
        let mut found = Vec::new();
        search(t, prop, &mut Vec::new(), &mut found);
        for (path, value) in found {
            // tree = path + [value]; the tree is kept when it is `Resources/<x>/Properties/...`
            let at = |i: usize| -> Option<bool> {
                if i < path.len() { Some(path[i].is("Properties")) } else if i == path.len() { Some(sval(value) == Some("Properties")) } else { None }
            };
            if !(path.len() + 1 > 2 && path[0].is("Resources") && at(2) == Some(true)) {
                continue;
            }
            let key = match path.last() {
                Some(Step::Key(k)) => *k,
                _ => continue,
            };
            let owner = resources.and_then(|r| path.get(1).and_then(|s| r.1.entries().iter().rev().find(|(k, _)| matches!(s, Step::Key(sk) if sk.py_key() == k.py_key() && sk.py_key().is_some()))));
            let dropped = owner.is_some_and(|(_, r)| suppressed(t, "W2501", r));
            let mut emit = |message: String| {
                if !dropped {
                    out.push(finding("W2501", key, message).with_path(path_of(&path)));
                }
            };
            let described = join(&path);
            if let Some(text) = sval(value) {
                if dyn_ref.search(text) {
                    if dyn_ssm.search(text) {
                        emit(format!("Password should use a secure dynamic reference for {described}"));
                    }
                } else {
                    emit(format!("Password shouldn't be hardcoded for {described}"));
                }
            } else if value.is_map() {
                let e = value.entries();
                if e.len() == 1 {
                    if e[0].0.as_str() == Some("Ref") {
                        let wanted = e[0].1.py_key();
                        let Some((pk, param)) = wanted.as_ref().and_then(|w| params.iter().rev().find(|(k, _)| k.py_key().as_ref() == Some(w))) else { continue };
                        let echo_off = match &param.kind {
                            Kind::Map(_) => param.entry("NoEcho").is_none_or(|(_, v)| !truthy(v)),
                            Kind::Seq(items) => {
                                if items.iter().any(|i| sval(i) == Some("NoEcho")) {
                                    return None; // list["NoEcho"]
                                }
                                true
                            }
                            Kind::Scalar { .. } => match sval(param) {
                                Some(s) if s.contains("NoEcho") => return None,
                                Some(_) => true,
                                None => return None, // `in` on None, a number or a boolean
                            },
                        };
                        if echo_off {
                            fix.push((sval(pk).map(str::to_string).unwrap_or_else(|| py_str(pk)), prop, pk));
                        }
                    }
                } else {
                    emit(format!("Inappropriate map found for password on {described}"));
                }
            }
        }
    }
    let section_key = section.map(|s| &s.0);
    for (name, used, pk) in fix {
        let at = if sval(pk).is_some() { pk } else { section_key? };
        out.push(Finding { path: Some(vec!["Parameters".into(), crate::rules::seg_key(pk)]), parent: None, rule: "W2501", message: format!("Parameter {name} used as {used}, therefore NoEcho should be True"), start: at.start, end: at.end });
    }
    Some(())
}

/// The resource a path under `Resources` belongs to (a Python dict lookup by the path's second step).
fn owner<'t>(t: &'t Node, path: &[Step]) -> Option<&'t Node> {
    let Some(Step::Key(name)) = path.get(1) else { return None };
    let want = name.py_key()?;
    t.entry("Resources")?.1.entries().iter().rev().find(|(k, _)| k.py_key().as_ref() == Some(&want)).map(|(_, v)| v)
}

/// `cfn.get_resources()`: the resources that are mappings with a `Type` that is not null.
pub(crate) fn resources(t: &Node) -> Vec<&(Node, Node)> {
    let Some(r) = t.get("Resources").filter(|r| r.is_map()) else { return Vec::new() };
    r.entries().iter().filter(|(_, v)| v.is_map() && has_type(v)).collect()
}

/// `get_resources()` keeps a resource whose `Type` is not None; `get_directives` reads `ignore_checks` only there
/// (rut 18-E3001: a resource without `Type` that ignores E3001 still gets it).
pub(crate) fn has_type(v: &Node) -> bool {
    v.get("Type").is_some_and(|ty| !matches!(py(ty), Py::None))
}

/// E3007: a resource and a parameter with the same name.
fn e3007(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let section = t.entry("Parameters");
    for (k, _) in resources(t) {
        let hit = match section.map(|s| &s.1) {
            None => false,
            Some(p) if p.is_map() => p.entries().iter().any(|(pk, _)| pk.py_key().is_some() && pk.py_key() == k.py_key()),
            Some(p) if p.is_seq() => p.items().iter().any(|i| i.py_key().is_some() && i.py_key() == k.py_key()),
            Some(p) => match (sval(p), sval(k)) {
                (Some(whole), Some(name)) => whole.contains(name),
                _ => return None,
            },
        };
        if hit {
            let name = sval(k)?; // a name that is not a string cannot be added to the message
            out.push(finding("E3007", k, format!("Resources and Parameters must not share name: {name}")).with_path(vec!["Resources".into(), crate::rules::seg_key(k)]));
        }
    }
    Some(())
}

/// E5001: what a module may not carry.
fn e5001(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let found = resources(t);
    let ends = |n: &Node| sval(n).is_some_and(|s| s.ends_with("::MODULE"));
    let modules: Vec<&Node> = found.iter().filter(|(_, v)| v.get("Type").is_some_and(ends)).map(|(k, _)| k).collect();
    for (rkey, values) in &found {
        if !values.entries().iter().any(|(_, v)| ends(v)) {
            continue;
        }
        let mut hits = Vec::new();
        search(t, "AWS::CloudFormation::Module", &mut Vec::new(), &mut hits);
        for (path, hv) in hits {
            let named = matches!(path.get(1), Some(Step::Key(n)) if n.py_key().is_some() && modules.iter().any(|m| m.py_key() == n.py_key()));
            if named && path.len() >= 3 && path[0].is("Resources") && path[2].is("Metadata") && !owner(t, &path).is_some_and(|r| suppressed(t, "E5001", r))
                && let Some(Step::Key(k)) = path.last()
            {
                out.push(finding("E5001", k, "The Metadata key AWS::CloudFormation::Module is reserved".to_string()).with_path(path_of(&path).into_iter().chain([crate::rules::seg_key(hv)]).collect()));
            }
        }
        let skip = suppressed(t, "E5001", values);
        let props = match values.entry("Properties") {
            None => None,
            Some((_, p)) if p.is_map() => Some(p),
            Some((_, p)) => {
                // `.get` on a null, a string or a list: `match` builds a list, cfn-lint drops it and prints E0002
                out.clear();
                out.push(crate::rules_solo::raised("E5001", format!("'{}' object has no attribute 'get'", crate::rules_solo::type_name(p))));
                return Some(());
            }
        };
        if let Some((k, _)) = props.and_then(|p| p.entry("Tags")).filter(|(_, v)| truthy(v) && !skip) {
            out.push(finding("E5001", k, "Tags is not permitted within Modules".to_string()).with_path(vec!["Resources".into(), crate::rules::seg_key(rkey), "Properties".into(), "Tags".into()]));
        }
        // `check_tags` runs before `check_policy` (Linux lot 4002 lo/002735)
        for policy in ["CreationPolicy", "UpdatePolicy"] {
            if let Some((k, _)) = values.entry(policy).filter(|(_, v)| truthy(v) && !skip) {
                out.push(finding("E5001", k, format!("{policy} is not permitted within Modules")).with_path(vec!["Resources".into(), crate::rules::seg_key(rkey), policy.into()]));
            }
        }
    }
    Some(())
}

/// `search_deep_keys` with the pattern `^Fn::ForEach::[a-zA-Z0-9]+$`: the paths of the keys that match.
fn search_re<'t>(n: &'t Node, path: &mut Vec<Step<'t>>, out: &mut Vec<Vec<Step<'t>>>) {
    for (k, v) in n.entries() {
        path.push(Step::Key(k));
        if let Some(name) = sval(k).and_then(|s| s.strip_prefix("Fn::ForEach::"))
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            out.push(path.clone());
        }
        search_re(v, path, out);
        path.pop();
    }
    for (i, v) in n.items().iter().enumerate() {
        path.push(Step::Index(i));
        search_re(v, path, out);
        path.pop();
    }
}

/// E1032: Fn::ForEach written without the AWS::LanguageExtensions transform.
fn e1032(template: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let declared = match template.get("Transform") {
        None => false,
        Some(x) if x.is_seq() => x.items().iter().any(|i| i.as_str() == Some("AWS::LanguageExtensions")),
        Some(x) => x.as_str() == Some("AWS::LanguageExtensions"),
    };
    if declared {
        return Some(());
    }
    let mut found = Vec::new();
    search_re(template, &mut Vec::new(), &mut found);
    // matches under `Globals` carry that prefix in the original: not followed
    if template.get("Globals").is_some_and(|g| {
        let mut x = Vec::new();
        search_re(g, &mut Vec::new(), &mut x);
        !x.is_empty()
    }) {
        return None;
    }
    for path in found {
        let Some(Step::Key(k)) = path.last() else { continue };
        let skip = path[0].is("Resources") && owner(template, &path).is_some_and(|r| suppressed(template, "E1032", r));
        if !skip {
            out.push(finding("E1032", k, format!("Missing Transform: Declare the AWS::LanguageExtensions Transform globally to enable use of the intrinsic function Fn::ForEach at {}", join(&path))).with_path(path_of(&path)));
        }
    }
    Some(())
}

/// cfn-lint drops duplicate matches (same rule, message, position).
fn dedup(found: Vec<Finding>, out: &mut Vec<Finding>) {
    let mut seen: Vec<(&str, String, Pos)> = Vec::new();
    for f in found {
        if !seen.contains(&(f.rule, f.message.clone(), f.start)) {
            seen.push((f.rule, f.message.clone(), f.start));
            out.push(f);
        }
    }
}

type Check = fn(&Node, &mut Vec<Finding>) -> Option<()>;

/// The value of `key` in a mapping as Python's dict keeps it (the last one written), with its entry.
fn last_entry<'a>(n: &'a Node, key: &str) -> Option<&'a (Node, Node)> {
    n.entries().iter().rev().find(|(k, _)| kstr(k).is_some() && sval(k) == Some(key))
}

/// An output exporting a name: its key, the `Name` key, its `Condition`.
type ExportUse<'a> = (&'a Node, &'a Node, Option<&'a Node>);

/// E6103 (`ExportUnique`, cfn-lint 1.63): two outputs export the same `Export.Name` and can exist together (no
/// `Condition`, the same one, or conditions the template solver lets both be true). `None` (silent) where the solver
/// is not ported for a pair of conditions.
fn e6103(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let Some(outputs) = t.get("Outputs").filter(|o| o.is_map()) else { return Some(()) };
    // `outputs.items()`: each name once, where first written, with its last value
    let mut names: Vec<(&Node, &Node)> = Vec::new();
    for (k, v) in outputs.entries() {
        match names.iter_mut().find(|(n, _)| py(n).repr() == py(k).repr()) {
            Some(e) => e.1 = v,
            None => names.push((k, v)),
        }
    }
    let mut exports: Vec<(String, Vec<ExportUse>)> = Vec::new();
    for (k, v) in names {
        if !v.is_map() {
            continue;
        }
        let Some((_, export)) = last_entry(v, "Export").filter(|(_, e)| e.is_map()) else { continue };
        let Some(name_entry) = last_entry(export, "Name") else { continue };
        let Py::Str(name) = py(&name_entry.1) else { continue };
        let cond = last_entry(v, "Condition").map(|(_, c)| c);
        let item = (k, &name_entry.0, cond);
        match exports.iter_mut().find(|(n, _)| *n == name) {
            Some((_, l)) => l.push(item),
            None => exports.push((name.to_string(), vec![item])),
        }
    }
    let together = |a: Option<&Node>, b: Option<&Node>| -> Option<bool> {
        let (Some(Py::Str(x)), Some(Py::Str(y))) = (a.map(py), b.map(py)) else { return Some(true) };
        if x == y {
            return Some(true);
        }
        if !crate::conditions::built(&x)? || !crate::conditions::built(&y)? {
            return None;
        }
        crate::conditions::tpl_sat(&[(x.to_string(), true), (y.to_string(), true)])
    };
    let mut found = Vec::new();
    for (name, entries) in &exports {
        if entries.len() < 2 {
            continue;
        }
        for (k, key, cond) in entries {
            let mut dups: Vec<String> = Vec::new();
            for (other, _, oc) in entries {
                if py(other).repr() != py(k).repr() && together(*cond, *oc)? {
                    dups.push(py(other).str().to_string());
                }
            }
            if dups.is_empty() {
                continue;
            }
            dups.sort();
            let list = dups.iter().map(|d| crate::load::py_repr(d)).collect::<Vec<_>>().join(", ");
            let message = format!("Export name {} is also used by output(s) [{list}]. Export names must be unique within a template", crate::load::py_repr(name));
            found.push(finding("E6103", key, message).with_path(vec!["Outputs".into(), crate::rules::seg_key(k), "Export".into(), "Name".into()]));
        }
    }
    out.extend(found);
    Some(())
}

/// Python's `int(str)` for E3733: surrounding whitespace, a sign, digits with single underscores between them.
fn py_int(s: &str) -> Option<i128> {
    let t = s.trim();
    let body = t.strip_prefix(['+', '-']).unwrap_or(t);
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") || !body.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return None;
    }
    t.replace('_', "").parse().ok()
}

/// `ReplicationGroupConfigurationEndPoint._is_cluster_enabled`: `Some(true)` enabled, `Some(false)` provably
/// disabled, `None` undetermined.
fn cluster_enabled(p: &Node) -> Option<bool> {
    if !p.is_map() {
        return None;
    }
    let get = |k: &str| last_entry(p, k).map(|(_, v)| v).filter(|v| !matches!(py(v), Py::None));
    if let Some(m) = get("ClusterMode") {
        return match py(m) {
            Py::Str(s) if s == "enabled" => Some(true),
            Py::Str(s) if s == "disabled" => Some(false),
            _ => None,
        };
    }
    if get("SnapshotName").is_some() || get("SnapshotArns").is_some() || get("GlobalReplicationGroupId").is_some() {
        return None;
    }
    if let Some(n) = get("NumNodeGroups") {
        let more = match py(n) {
            Py::Str(s) => py_int(&s)? > 1,
            Py::Bool(_) => return None,
            Py::Int(i) => i > 1,
            Py::BigInt(b) => !b.starts_with('-'),
            Py::Float(f) => f > 1.0,
            _ => return None,
        };
        if more {
            return Some(true);
        }
    }
    if let Some(n) = get("NodeGroupConfiguration") {
        if !n.is_seq() {
            return None;
        }
        if n.items().len() > 1 {
            return Some(true);
        }
    }
    if let Some(g) = get("CacheParameterGroupName") {
        let Py::Str(name) = py(g) else { return None };
        let name = name.to_lowercase();
        if name.ends_with(".cluster.on") {
            return Some(true);
        }
        return if name.starts_with("default.") { Some(false) } else { None };
    }
    Some(false)
}

/// `schema::location` for a [`search`] path: where it points, falling back to the nearest key that has a position.
fn step_location(n: &Node, path: &[Step]) -> Option<(Pos, Pos)> {
    let (first, rest) = path.split_first()?;
    let entry = match first {
        Step::Key(k) => n.entries().iter().find(|(x, _)| std::ptr::eq(x, *k)),
        Step::Index(_) => None,
    };
    let child = match first {
        Step::Key(_) => entry.map(|(_, v)| v),
        Step::Index(i) => n.items().get(*i),
    };
    if !rest.is_empty()
        && let Some(found) = child.and_then(|c| step_location(c, rest))
    {
        return Some(found);
    }
    entry.and_then(crate::schema::key_position)
}

/// E3733 (`ReplicationGroupConfigurationEndPoint`, cfn-lint 1.63): a `Fn::GetAtt` of `ConfigurationEndPoint.*` on an
/// `AWS::ElastiCache::ReplicationGroup` that is cluster mode disabled in every scenario of its `Fn::If` conditions.
/// The finding sits on the `Fn::GetAtt` key. `None` (silent) where the scenarios are not followed here.
fn e3733(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let mut getatts = Vec::new();
    search(t, "Fn::GetAtt", &mut Vec::new(), &mut getatts);
    for (name, res) in resources(t) {
        let Some(Py::Str(ty)) = res.get("Type").map(py) else { continue };
        if ty != "AWS::ElastiCache::ReplicationGroup" {
            continue;
        }
        let Some((_, props)) = last_entry(res, "Properties").filter(|(_, v)| v.is_map()) else { continue };
        // `get_value_from_scenario` raises on a malformed `Fn::If` (its `len()`): the exception loses the resource and
        // leaves one E0002 line (pc-74 p002493: `{"Fn::If": 99999999999}` beside a well-formed one)
        let scenarios = crate::rules_e3019::scenarios_of(t, props)?;
        let raised = scenarios.iter().find_map(|sc| crate::rules_res2::scenario_raise(props, sc.first().map(|(n, b)| (n.as_str(), *b))));
        if let Some(e) = raised {
            let f = Finding { path: None, parent: None, rule: "E0002", message: format!("Unknown exception while processing rule E3733: {}", crate::load::py_repr(&e)), start: Pos { line: 1, col: 1 }, end: Pos { line: 1, col: 2 } };
            if !out.iter().any(|o| o.rule == f.rule && o.message == f.message) {
                out.push(f);
            }
            continue;
        }
        let Some(resolved) = crate::rules_e3019::objects_of(t, props) else { continue };
        if resolved.iter().any(|o| cluster_enabled(o) != Some(false)) {
            continue;
        }
        let id = py(name).repr();
        for (path, value) in &getatts {
            if path.first().is_some_and(|s| s.is("Globals")) {
                continue;
            }
            let (resource, attribute) = match &value.kind {
                Kind::Scalar { .. } => {
                    let Py::Str(v) = py(value) else { continue };
                    let Some((r, a)) = v.split_once('.') else { continue };
                    (crate::load::py_repr(r), a.to_string())
                }
                Kind::Seq(items) if items.len() == 2 => {
                    let Py::Str(a) = py(&items[1]) else { continue };
                    (py(&items[0]).repr(), a.to_string())
                }
                _ => continue,
            };
            if resource != id || !attribute.starts_with("ConfigurationEndPoint.") {
                continue;
            }
            // `get_location_yaml`: a short form (`!GetAtt x.y`) has no `Fn::GetAtt` key of its own, so the finding
            // falls back to the nearest key above that has a position (`QueueName:`)
            let Some((start, end)) = step_location(t, path) else { continue };
            let message = format!("'{}.{attribute}' is not available on a cluster mode disabled replication group. 'ConfigurationEndPoint' is only returned when the replication group is clustered. Use 'PrimaryEndPoint' or 'ReadEndPoint' instead.", py(name).str());
            out.push(Finding { path: Some(path_of(path)), parent: None, rule: "E3733", message, start, end });
        }
    }
    Some(())
}

/// Run the rules of this module that are on. `template` is the template as written, `t` the one the rules run on.
pub fn run(template: &Node, t: &Node, out: &mut Vec<Finding>) {
    prepare(t);
    let off = OFF.with(|o| *o.borrow());
    let mut checks: Vec<(&str, &Node, Check)> = vec![("E1032", template, e1032 as Check)];
    let mut raises = !off;
    if !off {
        checks.extend([("W2501", t, w2501 as Check), ("E3007", t, e3007 as Check), ("E5001", t, e5001 as Check), ("E3022", t, crate::rules_solo::e3022 as Check), ("E0002", t, crate::rules_solo::e0002_parameters as Check), ("E6103", t, e6103 as Check), ("E3733", t, e3733 as Check)]);
    } else if template.get("Transform").is_some_and(|x| mentions(x, "AWS::Serverless")) && !has_key(template, "<<") {
        // E1032 reads the template before any transform, so the SAM transform does not switch it off; the raises of
        // E1029 and W1001 read the transformed template, which keeps a resource that is not a mapping as it was
        raises = true;
        // E6103 reads `Outputs` only, which the SAM transform leaves as written
        if !crate::providers::rule_config_unported() {
            checks.push(("E6103", t, e6103 as Check));
        }
    } else {
        checks.clear();
    }
    for (id, node, f) in checks {
        let mut found = Vec::new();
        if reported(id) && f(node, &mut found).is_some() {
            dedup(found, out);
        }
    }
    if raises && reported("E0002") {
        let mut found = Vec::new();
        crate::rules_raise::all(template, t, &mut found);
        dedup(found, out);
    }
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (probes in snip16).
    use super::*;
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        prepare(&t);
        if w2501(&t, &mut out).is_none() {
            out.clear(); // a raise drops everything
        }
        let mut v: Vec<String> = out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn w2501_passwords() {
        let y = "Parameters:\n  P1:\n    Type: String\n  P2:\n    Type: String\n    NoEcho: false\n  P3:\n    Type: String\n    NoEcho: true\n  P4:\n    Type: String\n    NoEcho: 0\n\
Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      MasterUserPassword: hunter2\n      DbPassword: \"{{resolve:ssm:/a/b:1}}\"\n      Password: \"{{resolve:ssm-secure:/a/b:1}}\"\n      AdminPassword: !Ref P1\n      AccountPassword: !Ref P2\n      KdcAdminPassword: !Ref P3\n      PasswordParam: !Ref P4\n      ADDomainJoinPassword: {Ref: P1, Foo: bar}\n      CrossRealmTrustPrincipalPassword: {}\n      Nested:\n        - Password: abc\n        - [{Password: !Ref P1}]\n        - Password: !Sub \"x\"\n        - Password: [a]\n        - Password: 5\n        - Password: yes\n";
        let got = lint(y);
        assert!(got.contains(&"2:3:2:5:W2501:Parameter P1 used as AdminPassword, therefore NoEcho should be True".to_string()));
        assert!(got.contains(&"2:3:2:5:W2501:Parameter P1 used as Password, therefore NoEcho should be True".to_string()));
        assert!(got.contains(&"4:3:4:5:W2501:Parameter P2 used as AccountPassword, therefore NoEcho should be True".to_string()));
        assert!(got.contains(&"10:3:10:5:W2501:Parameter P4 used as PasswordParam, therefore NoEcho should be True".to_string()));
        assert!(got.contains(&"17:7:17:25:W2501:Password shouldn't be hardcoded for Resources/Db/Properties/MasterUserPassword".to_string()));
        assert!(got.contains(&"18:7:18:17:W2501:Password should use a secure dynamic reference for Resources/Db/Properties/DbPassword".to_string()));
        assert!(got.contains(&"24:7:24:27:W2501:Inappropriate map found for password on Resources/Db/Properties/ADDomainJoinPassword".to_string()));
        assert!(got.contains(&"25:7:25:39:W2501:Inappropriate map found for password on Resources/Db/Properties/CrossRealmTrustPrincipalPassword".to_string()));
        assert!(got.contains(&"27:11:27:19:W2501:Password shouldn't be hardcoded for Resources/Db/Properties/Nested/0/Password".to_string()));
        assert_eq!(got.len(), 9);
    }

    #[test]
    fn w2501_json_and_raising_parameters() {
        let j = "{\"Parameters\": {\"P\": {\"Type\": \"String\"}}, \"Resources\": {\"Db\": {\"Type\": \"AWS::RDS::DBInstance\", \"Properties\": {\"Password\": \"abc\", \"DbPassword\": {\"Ref\": \"P\"}}}}, \"Outputs\": {\"O\": {\"Value\": {\"Password\": \"x\"}}}}\n";
        assert_eq!(lint(j), ["1:111:1:121:W2501:Password shouldn't be hardcoded for Resources/Db/Properties/Password", "1:17:1:20:W2501:Parameter P used as DbPassword, therefore NoEcho should be True"]);
        // cfn-lint raises (E0002) on these and reports no W2501 at all
        assert!(lint("Parameters:\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Password: abc\n").is_empty());
        assert!(lint("Parameters: [a]\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Password: abc\n").is_empty());
        assert!(lint("Parameters:\n  P4:\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Password: abc\n      AdminPassword: !Ref P4\n").is_empty());
    }

    fn lint_with(text: &str, f: Check, template_rules: bool) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let _ = template_rules;
        let mut out = Vec::new();
        if f(&t, &mut out).is_none() {
            out.clear();
        }
        let mut v: Vec<String> = out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn e3007_shared_names() {
        let y = "Parameters:\n  Same:\n    Type: String\n  Other:\n    Type: String\nResources:\n  Same:\n    Type: AWS::SNS::Topic\n  Other:\n    Properties: {}\n  Third: [a]\n";
        assert_eq!(lint_with(y, e3007, false), ["7:3:7:7:E3007:Resources and Parameters must not share name: Same"]);
        // a Parameters that is a string is searched for the name as text
        assert_eq!(lint_with("Parameters: Samestr\nResources:\n  Same:\n    Type: AWS::SNS::Topic\n  Third:\n    Type: AWS::SNS::Topic\n", e3007, false), ["3:3:3:7:E3007:Resources and Parameters must not share name: Same"]);
        // cfn-lint raises on a name that is a number
        assert!(lint_with("Resources:\n  Same:\n    Type: AWS::SNS::Topic\n  5:\n    Type: AWS::SNS::Topic\nParameters:\n  5:\n    Type: String\n", e3007, false).is_empty());
    }

    #[test]
    fn e5001_modules() {
        let y = "Resources:\n  Mod1:\n    Type: \"Some::IAM::Role::MODULE\"\n    CreationPolicy:\n      Foo: bar\n    UpdatePolicy: {}\n    Metadata:\n      AWS::CloudFormation::Module:\n        Name: x\n      Other:\n        AWS::CloudFormation::Module: y\n    Properties:\n      Tags:\n        - Key: k\n  Sneaky:\n    Type: AWS::SNS::Topic\n    Description: foo::MODULE\n    CreationPolicy: {A: b}\n    Properties:\n      Tags: [a]\n  Mod3: \"x::MODULE\"\n";
        assert_eq!(
            lint_with(y, e5001, false),
            [
                "13:7:13:11:E5001:Tags is not permitted within Modules",
                "18:5:18:19:E5001:CreationPolicy is not permitted within Modules",
                "20:7:20:11:E5001:Tags is not permitted within Modules",
                "4:5:4:19:E5001:CreationPolicy is not permitted within Modules",
                "8:7:8:34:E5001:The Metadata key AWS::CloudFormation::Module is reserved",
                "11:9:11:36:E5001:The Metadata key AWS::CloudFormation::Module is reserved",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
        // `Properties:` left empty makes cfn-lint raise: the E0002 line only
        let raised = lint_with("Resources:\n  Mod1:\n    Type: \"Some::IAM::Role::MODULE\"\n    CreationPolicy:\n      Foo: bar\n    Properties:\n", e5001, false);
        assert_eq!(raised.len(), 1);
        assert!(raised[0].ends_with("E0002:Unknown exception while processing rule E5001: \"'NoneType' object has no attribute 'get'\""), "{raised:?}");
    }

    #[test]
    fn e1032_foreach_without_the_transform() {
        let y = "Resources:\n  Fn::ForEach::Loop:\n    - Id\n    - [A, B]\n    - Topic${Id}:\n        Type: AWS::SNS::Topic\n  Other:\n    Type: AWS::SNS::Topic\n    Properties:\n      Tags:\n        - Fn::ForEach::Inner: [x]\nOutputs:\n  Fn::ForEach::bad-name:\n    - X\n";
        let m = "Missing Transform: Declare the AWS::LanguageExtensions Transform globally to enable use of the intrinsic function Fn::ForEach at";
        assert_eq!(lint_with(y, e1032, false), [format!("11:11:11:29:E1032:{m} Resources/Other/Properties/Tags/0/Fn::ForEach::Inner"), format!("2:3:2:20:E1032:{m} Resources/Fn::ForEach::Loop")]);
        assert!(lint_with(&format!("Transform: AWS::LanguageExtensions\n{y}"), e1032, false).is_empty());
    }
}
