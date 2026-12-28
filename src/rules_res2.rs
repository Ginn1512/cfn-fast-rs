//! Resource rules that stand alone (not on the schema engine): ported from `rules/resources/*.py`.
use crate::graph::sval;
use crate::load::{Kind, Node};
use crate::rules::Finding;
use crate::schema::{Ctx, Inst, Json, Py, VError, Validator, parse_json, py};
use std::sync::OnceLock;

/// Rules reported by default: 0 extra on all five yardsticks.
pub const PROVEN: &[&str] = &["E3710", "E3024", "W3696", "W3697", "E3039", "E3026", "E1051"];
/// Ported, reported only with `CFNRS_UNPROVEN`.
pub const UNPROVEN: &[&str] = &[];

#[allow(dead_code)]
pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

pub fn run(template: &Node, t: &Node, out: &mut Vec<Finding>) {
    // no transform gate: cfn-lint runs it whatever `Transform` holds (macros, `[]`, a mapping), on the expanded
    // template when the language extensions apply (tests/e3039_langext)
    if reported("E3039") {
        e3039(t, out);
    }
    if reported("E3026") && template.get("Transform").is_none_or(crate::rules_sections::sam_only) && !crate::transform::applies(template) {
        e3026(t, out);
    }
}

/// The group of `REGEX_DYN_REF` (`^.*{{(resolve:.+)}}.*$`, no `re.M`/`re.S`): the last `{{resolve:` that a later
/// `}}` closes, up to the last `}}`; a line break before the final one fails the match.
pub(crate) fn dyn_ref_group(s: &str) -> Option<&str> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.contains('\n') {
        return None;
    }
    s.rmatch_indices("{{resolve:").find_map(|(p, _)| {
        let g = p + 2;
        s.rfind("}}").filter(|q| *q > g + "resolve:".len()).map(|q| &s[g..q])
    })
}

/// E1051 `DynamicReferenceSecretsManagerPath`, the child of `DynamicReference.dynamicReference` (E1050): a reference
/// to secrets manager outside resource properties and parameter defaults. Only reached once `_all` holds
/// (`resolve`, a known service, three parts or more).
pub fn e1051<'t>(inst: &str, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(v) = dyn_ref_group(inst).filter(|_| reported("E1051")) else { return Vec::new() };
    let parts: Vec<&str> = v.split(':').collect();
    if parts.len() < 3 || parts[1] != "secretsmanager" {
        return Vec::new();
    }
    let p = &ctx.path;
    if p.len() >= 3 && ((p[0].is("Resources") && p[2].is("Properties")) || (p[0].is("Parameters") && p[2].is("Default"))) {
        return Vec::new();
    }
    let mut e = VError::new(format!("Dynamic reference {} to secrets manager can only be used in resource properties", crate::load::py_repr(v)));
    e.rule = Some("E1051");
    vec![e]
}

/// Last-wins `dict.get` on a mapping.
fn get<'a>(n: &'a Node, k: &str) -> Option<&'a Node> {
    n.entries().iter().rev().find(|(x, _)| sval(x) == Some(k)).map(|(_, v)| v)
}

/// `get_value_from_scenario` for one value: `None` when dropped (`AWS::NoValue`, null).
fn pick<'t>(v: &'t Node, sc: &[(String, bool)]) -> Option<&'t Node> {
    if let [(k, x)] = v.entries() {
        match sval(k) {
            Some("Fn::If") => {
                if let [c, a, b] = x.items()
                    && let Some(c) = c.as_str()
                    && let Some((_, val)) = sc.iter().find(|(n, _)| n == c)
                {
                    return pick(if *val { a } else { b }, sc);
                }
            }
            Some("Ref") if x.as_str() == Some("AWS::NoValue") => return None,
            _ => {}
        }
    }
    if matches!(py(v), Py::None) { None } else { Some(v) }
}

/// `Conditions.build_scenarios` of the names, in the order of `list(con)` (`None`: the template solver is not ported);
/// none when there are no names, or one `Conditions` did not build (`KeyError` on the first product: pc-205 lo/004765
/// `ReplicasPerNodeGroup: {"Fn::If": ["Missing", ...]}` beside `IsTesting`).
fn build_scenarios(mut free: Vec<String>) -> Option<Vec<Vec<(String, bool)>>> {
    use crate::conditions::{built, tpl_sat};
    let mut out = Vec::new();
    if free.is_empty() || free.iter().any(|n| built(n) == Some(false)) {
        return Some(out);
    }
    // past the 128 scenarios, a condition that can only have one value is fixed first and named last
    let mut fixed = Vec::new();
    if free.len() > 7 {
        let mut left = Vec::new();
        for n in free {
            match (tpl_sat(&[(n.clone(), true)])?, tpl_sat(&[(n.clone(), false)])?) {
                (t, f) if t != f => fixed.push((n, t)),
                _ => left.push(n),
            }
        }
        free = left;
    }
    // `itertools.product([True, False], ...)`: the last name changes first; it stops after 128 attempts
    for idx in 0..1usize << free.len().min(7) {
        let value = |i: usize| idx >> (free.len() - 1 - i).min(7) & 1 == 0;
        let sc: Vec<(String, bool)> = free.iter().enumerate().map(|(i, n)| (n.clone(), value(i))).chain(fixed.iter().cloned()).collect();
        if tpl_sat(&sc)? {
            out.push(sc);
        }
    }
    Some(out)
}

/// A mapping with the single key `k`.
fn single<'a>(n: &'a Node, k: &str) -> Option<&'a Node> {
    match n.entries() {
        [(x, v)] if sval(x) == Some(k) => Some(v),
        _ => None,
    }
}

/// E3026 `CacheClusterFailover`: a Redis replication group whose parameter group (`Ref` in
/// `CacheParameterGroupName`) sets `cluster-enabled: yes` needs automatic failover and more than one cache cluster.
/// A scenario names its conditions in the order of a Python `set` (`PYTHONHASHSEED=0`, or `--python-hash-seed`).
/// Silent where the original raises (the whole resource is lost then) and for forms of `check_value` not ported.
fn e3026(t: &Node, out: &mut Vec<Finding>) {
    use crate::rules_sections::{Step, locate};
    let Some(res) = t.get("Resources").filter(|r| r.is_map()) else { return };
    for (name, r) in crate::rules_misc::resources(t) {
        if get(r, "Type").and_then(sval) != Some("AWS::ElastiCache::ReplicationGroup") {
            continue;
        }
        let Some(props) = get(r, "Properties").filter(|p| p.is_map()) else { continue };
        let mut found = Vec::new();
        let mut raised = None;
        if e3026_one(res, name, r, props, &mut found, &mut raised).is_none() {
            // the original's exception loses the whole resource and leaves one E0002 line (identical lines print once)
            if let Some(e) = raised {
                let f = Finding { path: None, parent: None, rule: "E0002", message: format!("Unknown exception while processing rule E3026: {}", crate::load::py_repr(&e)), start: crate::load::Pos { line: 1, col: 1 }, end: crate::load::Pos { line: 1, col: 2 } };
                if !out.iter().any(|o| o.rule == f.rule && o.message == f.message) {
                    out.push(f);
                }
            }
            continue;
        }
        for (steps, message) in found {
            let mut path: Vec<Step> = vec![Step::Name("Resources"), Step::Key(name), Step::Name("Properties")];
            path.extend(steps.iter().map(|s| match s {
                Ok(n) => Step::Name(n),
                Err(i) => Step::Index(*i),
            }));
            let (start, end) = locate(t, &path);
            let segs = path.iter().map(|s| match s {
                Step::Key(k) => crate::rules::seg_key(k),
                Step::Name(n) => (*n).into(),
                Step::Index(i) => (*i).into(),
            });
            out.push(Finding { path: Some(segs.collect()), parent: None, rule: "E3026", message, start, end });
        }
    }
}

type Steps = Vec<Result<&'static str, usize>>;

/// The exception text `Template.get_value_from_scenario(obj, scenario)` raises on `obj`, if any: a one-key `Fn::If`
/// whose value has no `len()` (a number, a bool, null), a three-key mapping (`if_values[0]` is a `KeyError: 0`), or a
/// well-formed one with no scenario (`None.get`; `sc` is empty then). Mirrors its walk: top-level values, lists, and
/// the branch the scenario picks; mappings of other shapes are taken as they are.
pub(crate) fn scenario_raise(obj: &Node, sc: &[(String, bool)]) -> Option<String> {
    fn value(v: &Node, sc: &[(String, bool)]) -> Option<String> {
        match &v.kind {
            Kind::Seq(items) => items.iter().find_map(|i| value(i, sc)),
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::If") => {
                let x = &m[0].1;
                let (len, first): (usize, Option<Option<&str>>) = match &x.kind {
                    Kind::Seq(items) => (items.len(), Some(items.first().and_then(|f| matches!(py(f), Py::Str(_)).then(|| sval(f)).flatten()))),
                    Kind::Map(mm) => (mm.len(), None),
                    Kind::Scalar { .. } => match py(x) {
                        Py::Str(s) => (s.chars().count(), Some(Some(""))),
                        Py::Int(_) => return Some("object of type 'int' has no len()".into()),
                        Py::Float(_) => return Some("object of type 'float' has no len()".into()),
                        Py::Bool(_) => return Some("object of type 'bool' has no len()".into()),
                        Py::None => return Some("object of type 'NoneType' has no len()".into()),
                        _ => return None,
                    },
                };
                if len != 3 {
                    return None;
                }
                let Some(first) = first else { return Some("0".into()) };
                let cond = first?;
                if sc.is_empty() {
                    return Some("'NoneType' object has no attribute 'get'".into());
                }
                let (_, b) = sc.iter().find(|(n, _)| n == cond)?;
                value(x.items().get(if *b { 1 } else { 2 })?, sc)
            }
            _ => None,
        }
    }
    match &obj.kind {
        Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::If") && crate::graph::truthy(&m[0].1) => value(obj, sc),
        Kind::Map(m) => m.iter().find_map(|(_, v)| value(v, sc)),
        Kind::Seq(items) => items.iter().find_map(|i| value(i, sc)),
        _ => None,
    }
}

/// The matches of one replication group; `None` where the original raises or the case is not ported.
fn e3026_one(res: &Node, name: &Node, r: &Node, props: &Node, found: &mut Vec<(Steps, String)>, raised: &mut Option<String>) -> Option<()> {
    let value = get(props, "CacheParameterGroupName")?;
    // `get_values` + `check_value`: a `Ref` straight away, or one `Fn::If` whose branches are `Ref`s or scalars
    let (if_cond, branches): (Option<&str>, Vec<(Steps, &Node)>) = match single(value, "Fn::If") {
        Some(x) => {
            let [c, a, b] = x.items() else { return None };
            // `get_values` puts each branch back under the key and recurses: a null branch gives `None`, and
            // `matches.extend(None)` raises (Linux lot 3012 lo/008256); it runs before any condition is read
            if [a, b].iter().any(|v| matches!(py(v), Py::None)) {
                *raised = Some("'NoneType' object is not iterable".into());
                return None;
            }
            // a condition that is a mapping or a list: `get_conditions_from_path` keys a dict with it once a branch's
            // `Ref` names a resource (lot 207 lo/022511: "unhashable type: 'dict_node'")
            if c.is_map() || c.is_seq() {
                if [a, b].iter().any(|v| single(v, "Ref").and_then(sval).is_some_and(|n| get(res, n).is_some())) {
                    *raised = Some(format!("unhashable type: '{}'", if c.is_seq() { "list_node" } else { "dict_node" }));
                }
                return None;
            }
            (Some(c.as_str()?), vec![(vec![Ok("Fn::If"), Err(1)], a), (vec![Ok("Fn::If"), Err(2)], b)])
        }
        None if value.is_seq() => return None,
        None => (None, vec![(Vec::new(), value)]),
    };
    // `Err`: the `Ref` of a branch is a mapping or a list, which `_check_ref` hashes in its turn (after the branches
    // before it: pc-205 lo/000990 `{"Ref": {"Fn::Select": ...}}` in the false branch)
    let mut refs: Vec<(Steps, Result<&str, String>)> = Vec::new();
    for (steps, v) in branches {
        match single(v, "Ref") {
            Some(x) if matches!(x.kind, Kind::Scalar { .. }) => {
                if matches!(py(x), Py::Str(_))
                    && let Some(x) = sval(x).filter(|x| *x != "AWS::NoValue")
                {
                    refs.push((steps, Ok(x)));
                }
            }
            // `value in cfn.get_resources()` of `_check_ref` hashes the `Ref`'s value
            Some(x) if if_cond.is_none() => {
                *raised = Some(format!("unhashable type: '{}'", if x.is_seq() { "list_node" } else { "dict_node" }));
                return None;
            }
            Some(x) => refs.push((steps, Err(format!("unhashable type: '{}'", if x.is_seq() { "list_node" } else { "dict_node" })))),
            None if steps.is_empty() || matches!(v.kind, Kind::Scalar { .. }) => {}
            None => return None,
        }
    }
    let res_cond = get(r, "Condition").filter(|c| matches!(py(c), Py::Str(_))).and_then(sval).filter(|c| !c.is_empty());
    for (steps, x) in refs {
        let x = match x {
            Ok(x) => x,
            Err(m) => {
                *raised = Some(m);
                return None;
            }
        };
        let Some(pg) = get(res, x) else { continue };
        // `value in cfn.get_resources()`: a mapping whose `Type` is there and not null (lot Linux 3002 lo/002328: the
        // parameter group lost its `Type`, cfn-lint does not follow the `Ref`)
        if !pg.is_map() || get(pg, "Type").is_none_or(|t| matches!(py(t), Py::None)) {
            continue;
        }
        let pg_props = match get(pg, "Properties") {
            None => None,
            Some(p) if p.is_map() => get(p, "Properties"),
            // `.get("Properties", {})` of a resource `get_resources` lists (a `Type` that is not null)
            Some(p) if get(pg, "Type").is_some_and(|t| !matches!(py(t), Py::None)) => {
                *raised = Some(format!("'{}' object has no attribute 'get'", crate::rules_solo::type_name(p)));
                return None;
            }
            Some(_) => return None,
        };
        // `cfn.get_conditions_scenarios_from_object([properties, pg_properties])`
        let both = Node { kind: Kind::Seq([Some(props), pg_props].into_iter().flatten().cloned().collect()), start: props.start, end: props.end };
        let Ok(names) = crate::rules_e3019::object_conditions(&both) else {
            // the parameter group's `Properties` is a malformed `Fn::If`: the original raises on its `len()`
            *raised = pg_props.and_then(|p| scenario_raise(p, &[]));
            return None;
        };
        let mut scen = build_scenarios(names)?;
        // no scenario: the walk runs once with `scenario=None`, and an `Fn::If` raises `None.get` (pc-205 lo/003523)
        if scen.is_empty() {
            scen.push(Vec::new());
        }
        // `get_conditions_from_path` of the `Ref`: the branch of the `Fn::If`, and the resource's own `Condition`
        let mut pinned: Vec<(&str, bool)> = Vec::new();
        if let Some(c) = if_cond {
            pinned.push((c, matches!(steps.get(1), Some(Err(1)))));
        }
        if let Some(c) = res_cond {
            pinned.push((c, true));
        }
        let mut at_path = format!("Resources/{}/Properties/CacheParameterGroupName", sval(name).map(str::to_string).unwrap_or_else(|| crate::load::py_str(name)));
        for s in &steps {
            match s {
                Ok(n) => at_path += &format!("/{n}"),
                Err(i) => at_path += &format!("/{i}"),
            }
        }
        let at = |k: &'static str| -> (Steps, String) {
            let mut s = vec![Ok("CacheParameterGroupName")];
            s.extend(steps.iter().cloned());
            s.push(Ok("Ref"));
            s.push(Ok(k));
            (s, format!("{at_path}/Ref/{k}"))
        };
        for sc in &scen {
            if sc.iter().any(|(n, v)| pinned.iter().any(|(p, _)| p == n) && !pinned.contains(&(n.as_str(), *v))) {
                continue;
            }
            // `get_value_from_scenario` walks every value first and raises on a malformed `Fn::If` (its `len()`)
            if let Some(e) = pg_props.and_then(|p| scenario_raise(p, sc)) {
                *raised = Some(e);
                return None;
            }
            // a whole map picked by its `Fn::If` is taken as written: an `Fn::If` inside it is not resolved
            let whole = pg_props.is_some_and(|p| single(p, "Fn::If").is_some());
            let cluster = pg_props.and_then(|p| if whole { pick(p, sc) } else { Some(p) }).is_some_and(|p| {
                p.entries().iter().any(|(k, v)| {
                    let v = if whole { Some(v) } else { pick(v, sc) };
                    sval(k) == Some("cluster-enabled") && v.is_some_and(|v| matches!(py(v), Py::Str(s) if s == "yes"))
                })
            });
            if !cluster {
                continue;
            }
            if let Some(e) = scenario_raise(props, sc) {
                *raised = Some(e);
                return None;
            }
            let text: Vec<String> = sc.iter().map(|(n, v)| format!("when condition \"{n}\" is {}", if *v { "True" } else { "False" })).collect();
            let when = if text.is_empty() { String::new() } else { format!(" when {}", text.join(" and ")) };
            let c = |k: &str| get(props, k).and_then(|v| pick(v, sc));
            let failover_off = match c("AutomaticFailoverEnabled").map(py) {
                Some(Py::Bool(b)) => !b,
                Some(Py::Str(s)) => s.to_lowercase() != "true",
                Some(Py::Date(..) | Py::DateTime(_)) => return None,
                _ => false,
            };
            if failover_off {
                let (s, p) = at("AutomaticFailoverEnabled");
                found.push((s, format!("\"AutomaticFailoverEnabled\" must be misssing or True when setting up a cluster{when} at {p}")));
            }
            let truthy = |v: Option<&Node>| {
                v.is_some_and(|v| match py(v) {
                    Py::None => false,
                    Py::Bool(b) => b,
                    Py::Int(i) => i != 0,
                    Py::Float(f) => f != 0.0,
                    Py::Str(s) => !s.is_empty(),
                    Py::List(l) => !l.is_empty(),
                    Py::Dict(d) => !d.is_empty(),
                    _ => true,
                })
            };
            // `c_props.get("ReplicasPerNodeGroup") is not None`: an explicit null does not stop the check
            if truthy(c("NumNodeGroups")) || truthy(c("NodeGroupConfiguration")) || c("ReplicasPerNodeGroup").is_some_and(|v| !matches!(py(v), Py::None)) {
                continue;
            }
            let small = match c("NumCacheClusters").map(py) {
                None | Some(Py::Bool(_)) => true,
                Some(Py::Int(i)) => i <= 1,
                Some(Py::BigInt(s)) => s.starts_with('-'),
                Some(Py::Float(f)) => f <= 1.0,
                // `num_cache_nodes <= 1` on a value that is no number (pc-205 lo/002481: `NumCacheClusters: "10.0.0.0/33"`)
                Some(p @ (Py::Dict(_) | Py::Str(_) | Py::List(_) | Py::None)) => {
                    let ty = match p {
                        Py::Dict(_) => "dict_node",
                        Py::Str(_) => "str_node",
                        // `get_value` rebuilds a list as a plain `list` (pc-205 lo/016381)
                        Py::List(_) => "list",
                        _ => "NoneType",
                    };
                    *raised = Some(format!("'<=' not supported between instances of '{ty}' and 'int'"));
                    return None;
                }
                _ => return None,
            };
            if small {
                let (s, p) = at("NumCacheClusters");
                found.push((s, format!("\"NumCacheClusters\" must be greater than one when creating a cluster{when} at {p}")));
            }
        }
    }
    Some(())
}

/// A value `get_object_without_conditions` passes on untouched: no `Fn::If`, no `AWS::NoValue`, no null.
fn plain(n: &Node) -> bool {
    match &n.kind {
        Kind::Scalar { .. } => !matches!(py(n), Py::None),
        Kind::Seq(s) => s.iter().all(plain),
        Kind::Map(m) => m.iter().all(|(k, v)| !matches!(sval(k), Some("Fn::If")) && !(sval(k) == Some("Ref") && sval(v) == Some("AWS::NoValue")) && plain(v)),
    }
}

/// The type whose `.get` raises in `check_property_set` of E3039 (all four lists plain): the definitions until one
/// whose `AttributeName` is not a string (the rule returns there), then `KeySchema`, then each index and its own
/// `KeySchema`. `get_value_from_scenario` rebuilds the top lists and the lists in them as plain `list`s; the
/// `KeySchema` of an index is the node as written.
fn e3039_raise(defs: &[&Node], keys: Option<&Node>, idx: &[Option<&Node>], vector: Option<&Node>, name_of: impl Fn(&Node) -> Option<String>) -> Option<&'static str> {
    let top = |n: &Node| if n.is_seq() { "list" } else { crate::rules_solo::type_name(n) };
    for d in defs {
        if !d.is_map() {
            return Some(top(d));
        }
        name_of(d)?;
    }
    if let Some(k) = keys.into_iter().flat_map(|k| k.items()).find(|k| !k.is_map()) {
        return Some(top(k));
    }
    for i in idx.iter().flatten().flat_map(|v| v.items()) {
        if !i.is_map() {
            return Some(top(i));
        }
        let ks = i.entries().iter().rev().find(|(x, _)| sval(x) == Some("KeySchema")).map(|(_, v)| v).filter(|v| v.is_seq());
        if let Some(k) = ks.into_iter().flat_map(|k| k.items()).find(|k| !k.is_map()) {
            return Some(crate::rules_solo::type_name(k));
        }
    }
    // cfn-lint 1.64: a vector index that is a mapping reads its `SearchSchema` (one that is not a mapping is skipped)
    for i in vector.into_iter().flat_map(|v| v.items()).filter(|i| i.is_map()) {
        let ss = i.entries().iter().rev().find(|(x, _)| sval(x) == Some("SearchSchema")).map(|(_, v)| v).filter(|v| v.is_seq());
        if let Some(k) = ss.into_iter().flat_map(|k| k.items()).find(|k| !k.is_map()) {
            return Some(crate::rules_solo::type_name(k));
        }
    }
    None
}

/// The `SearchSchema` items of the vector indexes that are mappings (cfn-lint 1.64 `_get_vector_index_attributes`).
fn search_schemas(vector: Option<&Node>) -> Vec<Node> {
    let mut out = Vec::new();
    for i in vector.into_iter().flat_map(|v| v.items()).filter(|i| i.is_map()) {
        if let Some(ss) = i.entries().iter().rev().find(|(x, _)| sval(x) == Some("SearchSchema")).map(|(_, v)| v).filter(|v| v.is_seq()) {
            out.extend(ss.items().iter().cloned());
        }
    }
    out
}

/// E3039 `AttributeMismatch`: the names in `AttributeDefinitions` against those of every `KeySchema` of a DynamoDB
/// table. Silent where the original plays out conditions, raises (an item that is not a mapping) or reads a resource's
/// own `cfn-lint` metadata.
fn e3039(t: &Node, out: &mut Vec<Finding>) {
    for (name, r) in crate::rules_misc::resources(t) {
        if !r.is_map() || r.get("Type").and_then(sval) != Some("AWS::DynamoDB::Table") || r.get("Metadata").is_some() {
            continue;
        }
        let Some((pk, props)) = r.entries().iter().rev().find(|(k, _)| sval(k) == Some("Properties")).map(|(k, v)| (k, v)) else { continue };
        if !props.is_map() {
            continue;
        }
        fn get<'a>(n: &'a Node, k: &str) -> Option<&'a Node> {
            n.entries().iter().rev().find(|(x, _)| sval(x) == Some(k)).map(|(_, v)| v)
        }
        fn items(v: Option<&Node>) -> Vec<&Node> {
            v.map(|v| v.items().iter().collect()).unwrap_or_default()
        }
        let keys4 = ["AttributeDefinitions", "KeySchema", "GlobalSecondaryIndexes", "LocalSecondaryIndexes", "VectorIndexes"];
        let vals: Vec<Option<&Node>> = keys4.iter().map(|k| get(props, k)).collect();
        if vals.iter().flatten().any(|v| !plain(v)) {
            e3039_scenarios(t, name, pk, &vals, &keys4, out);
            continue;
        }
        if vals.iter().flatten().any(|v| !v.is_seq()) {
            continue;
        }
        let name_of = |n: &Node| get(n, "AttributeName").filter(|a| matches!(py(a), Py::Str(_))).and_then(sval).map(str::to_string);
        let mut attributes = std::collections::BTreeSet::new();
        let defs = items(vals[0]);
        if let Some(ty) = e3039_raise(&defs, vals[1], &vals[2..4], vals[4], name_of) {
            let e = crate::rules_solo::raised("E3039", format!("'{ty}' object has no attribute 'get'"));
            if !out.iter().any(|f| f.rule == "E0002" && f.message == e.message) {
                out.push(e); // cfn-lint keeps one of equal matches
            }
            continue;
        }
        let mut ok = true;
        for d in defs {
            match name_of(d) {
                Some(s) => {
                    attributes.insert(s);
                }
                None => ok = false,
            }
        }
        let mut schemas: Vec<&Node> = items(vals[1]);
        for idx in [vals[2], vals[3]] {
            for i in items(idx) {
                if !i.is_map() {
                    ok = false;
                    continue;
                }
                match get(i, "KeySchema") {
                    Some(k) if k.is_seq() => schemas.extend(k.items().iter()),
                    _ => {}
                }
            }
        }
        let vector = search_schemas(vals[4]);
        schemas.extend(vector.iter());
        if !ok || schemas.iter().any(|s| !s.is_map()) {
            continue;
        }
        let keys: std::collections::BTreeSet<String> = schemas.iter().filter_map(|s| name_of(s)).collect();
        if attributes == keys {
            continue;
        }
        let list = |s: &std::collections::BTreeSet<String>| format!("[{}]", s.iter().map(|x| crate::load::py_repr(x)).collect::<Vec<_>>().join(", "));
        let at = format!("Resources/{}/Properties", sval(name).map(str::to_string).unwrap_or_else(|| crate::load::py_str(name)));
        let message = format!("The set of Attributes in AttributeDefinitions: {} and KeySchemas: {} must match at {at}", list(&attributes), list(&keys));
        let path = vec!["Resources".into(), crate::rules::seg_key(name), "Properties".into()];
        out.push(Finding { path: Some(path), parent: None, rule: "E3039", message, start: pk.start, end: pk.end });
    }
}

/// E3039 where `Fn::If` or `AWS::NoValue` sit in the four lists: `get_object_without_conditions` with those property
/// names plays the scenarios out (src/rules_e3019.rs), and `check_property_set` runs on each object; equal messages
/// are one match. Silent where an item would make the original raise (not a mapping) or a value is null.
fn e3039_scenarios(t: &Node, name: &Node, pk: &Node, vals: &[Option<&Node>], keys4: &[&str], out: &mut Vec<Finding>) {
    if vals.iter().flatten().any(|v| matches!(py(v), Py::None)) {
        return;
    }
    let key = |k: &str| Node { kind: Kind::Scalar { value: k.to_string(), plain: false }, start: pk.start, end: pk.end };
    let o = Node { kind: Kind::Map(keys4.iter().zip(vals).filter_map(|(k, v)| v.map(|v| (key(k), v.clone()))).collect()), start: pk.start, end: pk.end };
    let Some(objs) = crate::rules_e3019::objects_of(t, &o) else { return };
    fn get<'a>(n: &'a Node, k: &str) -> Option<&'a Node> {
        n.entries().iter().rev().find(|(x, _)| sval(x) == Some(k)).map(|(_, v)| v)
    }
    let name_of = |n: &Node| get(n, "AttributeName").filter(|a| matches!(py(a), Py::Str(_))).and_then(sval).map(str::to_string);
    let mut messages: Vec<String> = Vec::new();
    for obj in &objs {
        let lists: Vec<Option<&Node>> = keys4.iter().map(|k| get(obj, k)).collect();
        if lists.iter().flatten().any(|v| !v.is_seq()) {
            continue;
        }
        let items = |v: Option<&Node>| -> Vec<Node> { v.map(|v| v.items().to_vec()).unwrap_or_default() };
        // an item that is not a mapping raises in `check_property_set`: the resource's matches go, E0002 stays
        // (Linux lot 3022 lo/001402: `KeySchema: ["a"]` beside an `Fn::If`)
        let defs: Vec<&Node> = lists[0].map(|v| v.items().iter().collect()).unwrap_or_default();
        if let Some(ty) = e3039_raise(&defs, lists[1], &lists[2..4], lists[4], name_of) {
            let e = crate::rules_solo::raised("E3039", format!("'{ty}' object has no attribute 'get'"));
            if !out.iter().any(|f| f.rule == "E0002" && f.message == e.message) {
                out.push(e);
            }
            return;
        }
        let mut attributes = std::collections::BTreeSet::new();
        let mut stop = false;
        for d in items(lists[0]) {
            if !d.is_map() {
                return;
            }
            match name_of(&d) {
                Some(s) => {
                    attributes.insert(s);
                }
                None => {
                    stop = true;
                    break;
                }
            }
        }
        if stop {
            continue;
        }
        let mut schemas: Vec<Node> = items(lists[1]);
        for i in items(lists[2]).into_iter().chain(items(lists[3])) {
            if !i.is_map() {
                return;
            }
            match get(&i, "KeySchema") {
                Some(k) if k.is_seq() => schemas.extend(k.items().iter().cloned()),
                None => {}
                Some(_) => {}
            }
        }
        schemas.extend(search_schemas(lists[4]));
        if schemas.iter().any(|s| !s.is_map()) {
            return;
        }
        let keys: std::collections::BTreeSet<String> = schemas.iter().filter_map(&name_of).collect();
        if attributes == keys {
            continue;
        }
        let list = |s: &std::collections::BTreeSet<String>| format!("[{}]", s.iter().map(|x| crate::load::py_repr(x)).collect::<Vec<_>>().join(", "));
        let at = format!("Resources/{}/Properties", sval(name).map(str::to_string).unwrap_or_else(|| crate::load::py_str(name)));
        let message = format!("The set of Attributes in AttributeDefinitions: {} and KeySchemas: {} must match at {at}", list(&attributes), list(&keys));
        if !messages.contains(&message) {
            messages.push(message);
        }
    }
    for message in messages {
        let path = vec!["Resources".into(), crate::rules::seg_key(name), "Properties".into()];
        out.push(Finding { path: Some(path), parent: None, rule: "E3039", message, start: pk.start, end: pk.end });
    }
}

/// E3710 `Lifecycle.lifecycle`: the provider schema's `lifecycle` of a service that has been shut down; its children
/// W3696 (sunset) and W3697 (maintenance) report the services on their way out.
pub fn lifecycle<'t>(lc: &Json, type_name: Option<&str>) -> Vec<VError<'t>> {
    let Json::Obj(_) = lc else { return Vec::new() };
    let (rule, plain, dated) = match lc.get("status").and_then(Json::as_str) {
        Some("shutdown") => ("E3710", "that has been shut down", "that was shut down on {d}"),
        Some("sunset") => ("W3696", "that is sunsetting", "that will be shut down on {d}. Plan to migrate to an alternative"),
        Some("maintenance") => {
            ("W3697", "in maintenance mode", "in maintenance mode since {d}. Consider migrating to an alternative")
        }
        _ => return Vec::new(),
    };
    if !reported("E3710") || !reported(rule) {
        return Vec::new();
    }
    let type_name = crate::load::py_repr(type_name.unwrap_or(""));
    let tail = match lc.get("date") {
        Some(Json::Str(d)) if !d.is_empty() => dated.replace("{d}", d),
        _ => plain.to_string(),
    };
    let mut e = VError::new(format!("Resource type {type_name} is from a service {tail}"));
    e.rule = Some(rule);
    vec![e]
}

/// E3024 `Tagging.tagging`: a taggable type's `Properties` against `tagging.json`; the errors are named `tagging`.
pub fn tagging<'t>(v: &Validator<'_, '_>, t: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    if !matches!(t.get("taggable"), Some(Json::Bool(true))) || !reported("E3024") {
        return Vec::new();
    }
    let schema = S.get_or_init(|| parse_json(include_str!("../data/schemas/other/resources/tagging.json")).expect("embedded schema"));
    let c = Ctx { add_cfn_lint_keyword: false, ..ctx.clone() };
    v.descend(inst, schema, &c, None, None, None)
        .into_iter()
        .map(|mut e| {
            // `err.validator = "tagging"`: the error is E3024's, whichever keyword (a function's too) produced it
            e.keyword = Some("tagging".into());
            // a child rule that cfn-lint set on the error itself (W1020 from `Fn::Sub`) stays; the ids this engine
            // puts on function errors ahead of time are the parent's to replace
            if !matches!(e.rule, Some(r) if r.starts_with("W10") || r == "E1031" || r == "E1030") {
                e.rule = None;
            }
            e
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's (corpus/templates/bad/resources/dynamodb/undefined_attribute_definition.yaml).
    use super::*;

    fn lint(text: &str) -> Vec<String> {
        let t = crate::load::load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        run(&t, &t, &mut out);
        out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect()
    }

    #[test]
    fn e3039_compares_the_attribute_sets() {
        let y = "Resources:\n  T:\n    Type: AWS::DynamoDB::Table\n    Properties:\n      AttributeDefinitions:\n        - AttributeName: Album\n      KeySchema:\n        - AttributeName: Album\n        - AttributeName: Artist\n";
        assert_eq!(
            lint(y),
            ["4:5:4:15:E3039:The set of Attributes in AttributeDefinitions: ['Album'] and KeySchemas: ['Album', 'Artist'] must match at Resources/T/Properties"]
        );
        // the original plays conditions out: silent here
        assert!(lint(&y.replace("- AttributeName: Artist", "- Fn::If: [C, {AttributeName: Artist}, {AttributeName: Album}]")).is_empty());
        assert!(lint(&y.replace("Artist", "Album")).is_empty());
    }

    /// cfn-lint 1.61.0 on corpus/templates/bad/resources/elasticache/cache_cluster_failover.yaml (all five lines).
    #[test]
    fn e3026_plays_the_condition_of_the_parameter_group_out() {
        let y = include_str!("../corpus/templates/bad/resources/elasticache/cache_cluster_failover.yaml");
        // the condition solver is set up by the full run
        let lint = |y: &str| -> Vec<String> {
            let t = crate::load::load(y).ok().flatten().unwrap();
            crate::rules::run(&t).iter().filter(|f| f.rule == "E3026").map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect()
        };
        let got: Vec<String> = lint(y).into_iter().map(|l| l.split(" at ").next().unwrap().to_string()).collect();
        let at = |n: u32| format!("{n}:7:{n}:30:E3026:");
        assert_eq!(
            got,
            [
                format!("{}\"AutomaticFailoverEnabled\" must be misssing or True when setting up a cluster when when condition \"isCluster\" is True", at(39)),
                format!("{}\"AutomaticFailoverEnabled\" must be misssing or True when setting up a cluster when when condition \"isCluster\" is False", at(58)),
                format!("{}\"NumCacheClusters\" must be greater than one when creating a cluster when when condition \"isCluster\" is False", at(58)),
                format!("{}\"NumCacheClusters\" must be greater than one when creating a cluster", at(77)),
                format!("{}\"NumCacheClusters\" must be greater than one when creating a cluster", at(94)),
            ]
        );
        // a string count makes `<=` raise in the original: the whole resource is lost
        let raise = y.replace("NumCacheClusters: 1  # Failure", "NumCacheClusters: '1'  # Failure");
        assert_eq!(lint(&raise).iter().filter(|l| l.contains("E3026")).count(), 4);
    }

    /// cfn-lint 1.61.0 on the mutants of /tmp/an isolated user-home/mut2 (73 lines such as lo/000004.json 1:806).
    #[test]
    fn e1051_secrets_manager_only_in_resource_properties() {
        assert_eq!(dyn_ref_group("x{{resolve:secretsmanager:a:SecretString:b}}y"), Some("resolve:secretsmanager:a:SecretString:b"));
        assert_eq!(dyn_ref_group("{{resolve:ssm:a}} {{resolve:secretsmanager:b}}}}\n"), Some("resolve:secretsmanager:b}}"));
        assert_eq!(dyn_ref_group("a\n{{resolve:secretsmanager:b}}"), None);
        assert_eq!(dyn_ref_group("{{resolve:}}"), None);
        let lint = |y: &str| -> Vec<String> {
            let t = crate::load::load(y).ok().flatten().unwrap();
            crate::rules::run(&t).iter().filter(|f| f.rule == "E1051").map(|f| format!("{}:{}:{}", f.start.line, f.start.col, f.message)).collect()
        };
        let y = "Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: '{{resolve:secretsmanager:a:SecretString:b}}'\nOutputs:\n  O:\n    Value: '{{resolve:secretsmanager:a:SecretString:b}}'\n";
        assert_eq!(lint(y), ["8:5:Dynamic reference 'resolve:secretsmanager:a:SecretString:b' to secrets manager can only be used in resource properties"]);
        assert!(lint(&y.replace("secretsmanager:a:SecretString:b}}'\n", "ssm:a}}'\n")).is_empty());
    }

    #[test]
    fn lifecycle_children_carry_their_own_ids() {
        let lc = parse_json(r#"{"status": "maintenance", "date": "2025-01-01"}"#).unwrap();
        let e = lifecycle(&lc, Some("AWS::X::Y"));
        assert_eq!(e[0].rule, Some("W3697"));
        assert_eq!(e[0].message, "Resource type 'AWS::X::Y' is from a service in maintenance mode since 2025-01-01. Consider migrating to an alternative");
        let lc = parse_json(r#"{"status": "sunset"}"#).unwrap();
        assert_eq!(lifecycle(&lc, Some("A")).first().map(|e| e.message.as_str()), Some("Resource type 'A' is from a service that is sunsetting"));
    }
}
