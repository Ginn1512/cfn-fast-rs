//! cfn-lint's `cfnGather` keyword (`jsonschema/_keywords_cfn.py` of 1.61.0, MIT-0): gather properties of the resource
//! being validated (local entries) and of the resources it references (remote entries, followed through `Ref` or
//! `Fn::GetAtt`) into one object, resolve the `$data`/`$lookup` values of the entry's schema against it, validate,
//! and move each error back to where the property is: the local resource (`path`) or the referenced one
//! (`path_override`). Where cfn-lint's condition solver or a Python exception would decide, cfn-rs gives up and stays
//! silent rather than guess.
use crate::load::{Kind, Node, Pos};
use crate::schema::{Ctx, Inst, Json, Py, Seg, VError, Validator, is_function, py};

/// Conditions pinned on the way to a value: (name, value).
type Pins = Vec<(String, bool)>;
/// cfn-lint would go where cfn-rs does not follow (condition solver not ported, Python exception): silent.
struct GiveUp;

fn leak<T>(x: T) -> &'static T {
    Box::leak(Box::new(x))
}

fn str_node(s: &str) -> Node {
    Node { kind: Kind::Scalar { value: s.to_string(), plain: false }, start: Pos::default(), end: Pos::default() }
}

/// A schema value as a template value (a `default` of a gathered property).
fn node_of(j: &Json) -> Node {
    let scalar = |v: String| Kind::Scalar { value: v, plain: true };
    let kind = match j {
        Json::Null => scalar("null".into()),
        Json::Bool(b) => scalar(if *b { "true" } else { "false" }.into()),
        Json::Int(i) => scalar(i.to_string()),
        Json::Float(f) => scalar(crate::schema::py_float(*f)),
        Json::Str(s) => Kind::Scalar { value: s.clone(), plain: false },
        Json::Arr(a) => Kind::Seq(a.iter().map(node_of).collect()),
        Json::Obj(o) => Kind::Map(o.iter().map(|(k, v)| (str_node(k), node_of(v))).collect()),
    };
    Node { kind, start: Pos::default(), end: Pos::default() }
}

/// A gathered value as Python sees it, for `$data` (`None`: a value cfn-rs does not carry as JSON).
fn json_of(p: &Py) -> Option<Json> {
    Some(match p {
        Py::None => Json::Null,
        Py::Bool(b) => Json::Bool(*b),
        Py::Int(i) => Json::Int(i64::try_from(*i).ok()?),
        Py::Float(f) => Json::Float(*f),
        Py::Str(s) => Json::Str(s.to_string()),
        Py::List(l) => Json::Arr(l.iter().map(json_of).collect::<Option<_>>()?),
        Py::Dict(d) => {
            let mut out: Vec<(String, Json)> = Vec::new();
            for (k, v) in d {
                let Py::Str(k) = k else { return None };
                let v = json_of(v)?;
                match out.iter_mut().find(|(x, _)| x == k) {
                    Some(slot) => slot.1 = v,
                    None => out.push((k.to_string(), v)),
                }
            }
            Json::Obj(out)
        }
        _ => return None,
    })
}

fn entry<'t>(n: &'t Node, key: &str) -> Option<&'t Node> {
    n.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key)).map(|(_, v)| v)
}

fn to_path(p: &str) -> Vec<&str> {
    if p.is_empty() || p == "." {
        return Vec::new();
    }
    p.trim_matches('/').split('/').collect()
}

/// Whether the conditions can hold together.
fn possible(pins: &Pins, ctx: &Ctx) -> Result<bool, GiveUp> {
    let names: Vec<&str> = pins.iter().map(|(c, _)| c.as_str()).collect();
    let bits = pins.iter().enumerate().fold(0u32, |b, (i, (_, v))| b | (u32::from(*v) << i));
    crate::rules_resources::scenarios(&names, ctx).map(|ok| ok.contains(&bits)).ok_or(GiveUp)
}

/// `get_value_from_path`: every value at `path` (`None`: missing, `AWS::NoValue`, not a mapping), with the conditions
/// pinned by the `Fn::If`s on the way.
fn walk<'t>(n: Option<&'t Node>, path: &[&str], pins: &Pins, ctx: &Ctx, out: &mut Vec<(Option<&'t Node>, Pins)>) -> Result<(), GiveUp> {
    let Some(n) = n else {
        out.push((None, pins.clone()));
        return Ok(());
    };
    if let Some((f, v)) = is_function(&Inst::of(n)) {
        if f == "Fn::If" {
            let args = v.items();
            if !v.is_seq() || args.len() != 3 {
                return Ok(());
            }
            let Py::Str(cond) = py(&args[0]) else { return Err(GiveUp) };
            for (i, value) in [(1, true), (2, false)] {
                let mut p = pins.clone();
                match p.iter().find(|(c, _)| *c == cond) {
                    // a name `Conditions` does not have pins nothing
                    _ if crate::rules_fnval::undefined(&cond) => {}
                    Some((_, b)) if *b != value => continue,
                    Some(_) => {}
                    None => {
                        p.push((cond.to_string(), value));
                        if !possible(&p, ctx)? {
                            continue;
                        }
                    }
                }
                walk(Some(&args[i]), path, &p, ctx, out)?;
            }
        } else if f == "Ref" && matches!(py(v), Py::Str(s) if s == "AWS::NoValue") {
            out.push((None, pins.clone()));
        } else if path.is_empty() {
            out.push((Some(n), pins.clone()));
        }
        return Ok(());
    }
    let Some((key, rest)) = path.split_first() else {
        out.push((Some(n), pins.clone()));
        return Ok(());
    };
    match &n.kind {
        Kind::Seq(items) if *key == "*" => items.iter().try_for_each(|i| walk(Some(i), rest, pins, ctx, out)),
        Kind::Map(_) => walk(entry(n, key), rest, pins, ctx, out),
        _ => {
            out.push((None, pins.clone()));
            Ok(())
        }
    }
}

/// `_resolve_reference`: the resource a `Ref` or `Fn::GetAtt` names.
fn reference(n: &Node) -> Option<String> {
    let (f, v) = is_function(&Inst::of(n))?;
    match (f, py(v)) {
        ("Ref", Py::Str(s)) => Some(s.into_owned()),
        ("Fn::GetAtt", Py::Str(s)) => Some(s.split('.').next().unwrap_or_default().to_string()),
        ("Fn::GetAtt", Py::List(l)) if !l.is_empty() => match &l[0] {
            Py::Str(s) => Some(s.to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// `context.resources[name].type` (`Custom::*` read as `AWS::CloudFormation::CustomResource`).
fn resource_type(resources: &Node, name: &str) -> Option<String> {
    let r = entry(resources, name).filter(|r| r.is_map())?;
    let Py::Str(t) = py(entry(r, "Type")?) else { return None };
    Some(if t.starts_with("Custom::") { "AWS::CloudFormation::CustomResource".to_string() } else { t.into_owned() })
}

fn matches_filter(t: Option<&str>, spec: &Json) -> bool {
    match spec.get("filter").and_then(|f| f.get("type")) {
        Some(want) => t.is_some_and(|t| want.as_str() == Some(t)),
        None => true,
    }
}

/// `_canonicalize_reference`: a `Fn::GetAtt` of `attribute`, whose value is the resource's own `Ref`, as that `Ref`.
fn canonical(n: &Node, attribute: &str) -> Node {
    let name = match is_function(&Inst::of(n)) {
        Some(("Fn::GetAtt", v)) if v.is_seq() => match v.items() {
            [name, a] if matches!(py(a), Py::Str(s) if s == attribute) => Some(name.clone()),
            _ => None,
        },
        Some(("Fn::GetAtt", v)) => match py(v) {
            Py::Str(s) => s.split_once('.').filter(|(_, a)| *a == attribute).map(|(name, _)| str_node(name)),
            _ => None,
        },
        _ => None,
    };
    name.map_or_else(|| n.clone(), |name| Node { kind: Kind::Map(vec![(str_node("Ref"), name)]), ..*n })
}

/// A resource a remote reference selects: name, type, the conditions pinned on the way.
type Target = (String, String, Pins);
/// One gathered entry: (key, value, property path) of each property found; `V` is the value, or first every value the
/// `Fn::If`s on the way can give, with the conditions pinned.
type Entry<V = Node> = Vec<(String, V, Vec<String>)>;
type Found = Entry<Vec<(Node, Pins)>>;

/// `_gather_properties`: from the local properties, or from `Resources/<name>/Properties`.
fn gather_props(spec: &Json, local: &Node, remote: Option<(&Node, &str, Option<&str>)>, pins: &Pins, ctx: &Ctx) -> Result<Found, GiveUp> {
    let mut out = Vec::new();
    let empty = Json::Obj(Vec::new());
    for (key, p) in spec.get("properties").unwrap_or(&empty).entries() {
        let prop_path = |s: &str| s.trim_matches('/').split('/').map(str::to_string).collect::<Vec<_>>();
        if p.as_str() == Some("$type") {
            if let Some(t) = remote.and_then(|r| r.2) {
                out.push((key.clone(), vec![(str_node(t), pins.clone())], prop_path("$type")));
            }
            continue;
        }
        let (path, default) = match p {
            Json::Str(s) => (s.as_str(), None),
            _ => (p.get("path").and_then(Json::as_str).unwrap_or_default(), p.get("default")),
        };
        let parts = to_path(path);
        let mut found = Vec::new();
        match remote {
            Some((resources, name, _)) => {
                let full: Vec<&str> = [name, "Properties"].into_iter().chain(parts.iter().copied()).collect();
                walk(Some(resources), &full, pins, ctx, &mut found)?;
            }
            None => walk(Some(local), &parts, pins, ctx, &mut found)?,
        }
        // `if val is None: continue` (a JSON/YAML null too: pc-207 lo/022663), then `Ref: AWS::NoValue`
        let attribute = p.get("resolveReference").and_then(Json::as_str);
        let mut values: Vec<(Node, Pins)> = found.into_iter().filter_map(|(v, pins)| Some((v?, pins))).filter(|(v, _)| !matches!(py(v), Py::None) && !crate::schema::is_novalue(v)).map(|(v, pins)| (attribute.map_or_else(|| v.clone(), |a| canonical(v, a)), pins)).collect();
        if let (true, Some(d)) = (values.is_empty(), default) {
            values.push((node_of(d), pins.clone()));
        }
        if !values.is_empty() {
            out.push((key.clone(), values, prop_path(path)));
        }
    }
    Ok(out)
}

/// Python's `float()` of a schema value (`None`: `ValueError`/`TypeError`, the keyword is left out).
fn py_float(j: &Json) -> Result<Option<f64>, GiveUp> {
    Ok(match j {
        Json::Bool(b) => Some(f64::from(u8::from(*b))),
        Json::Int(i) => Some(*i as f64),
        Json::Float(f) => Some(*f),
        Json::Str(s) if s.contains('_') => return Err(GiveUp),
        Json::Str(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    })
}

/// Python's `int()` of a schema value.
fn py_int(j: &Json) -> Result<Option<i64>, GiveUp> {
    Ok(match j {
        Json::Bool(b) => Some(i64::from(*b)),
        Json::Int(i) => Some(*i),
        Json::Float(f) if f.is_infinite() => return Err(GiveUp),
        Json::Float(f) if f.is_nan() => None,
        Json::Float(f) => Some(f.trunc() as i64),
        Json::Str(s) if s.contains('_') => return Err(GiveUp),
        Json::Str(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    })
}

/// `resolve_data_reference`: `None` is `_UNRESOLVED`.
fn data_ref(v: &Json, root: &Json) -> Option<Json> {
    if let Some(lookup) = v.get("$lookup") {
        if !matches!(lookup, Json::Obj(_)) {
            return Some(v.clone());
        }
        let key = data_ref(lookup.get("key").unwrap_or(&Json::Null), root)?;
        let Json::Str(key) = key else { return None };
        return lookup.get("map").and_then(|m| m.get(&key)).cloned();
    }
    let Some(pointer) = v.get("$data") else { return Some(v.clone()) };
    let Some(pointer) = pointer.as_str().filter(|p| p.starts_with('/')) else { return Some(v.clone()) };
    let mut cur = root;
    for part in pointer.trim_matches('/').split('/') {
        cur = match cur {
            Json::Obj(_) => cur.get(part)?,
            Json::Arr(a) => a.get(part.trim().parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur.clone())
}

fn json_function(j: &Json) -> bool {
    matches!(j, Json::Obj(o) if o.len() == 1 && (crate::schema::FUNCTIONS.contains(&o[0].0.as_str()) || ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition"].contains(&o[0].0.as_str())))
}

/// `resolve_data_in_schema`.
fn resolve(schema: &Json, root: &Json, intrinsics: bool) -> Result<Json, GiveUp> {
    const NUMERIC: [&str; 4] = ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"];
    const INTEGER: [&str; 4] = ["minLength", "maxLength", "minItems", "maxItems"];
    match schema {
        Json::Obj(o) => {
            let mut out: Vec<(String, Json)> = Vec::new();
            let set = |out: &mut Vec<(String, Json)>, k: &str, v: Json| match out.iter_mut().find(|(x, _)| x == k) {
                Some(slot) => slot.1 = v,
                None => out.push((k.to_string(), v)),
            };
            for (k, v) in o {
                let k = k.as_str();
                if NUMERIC.contains(&k) || INTEGER.contains(&k) || ["const", "enum", "pattern"].contains(&k) {
                    let Some(r) = data_ref(v, root).filter(|r| intrinsics || !json_function(r)) else {
                        set(&mut out, "cfnUnresolved", Json::Bool(true));
                        continue;
                    };
                    let r = if NUMERIC.contains(&k) {
                        match py_float(&r)? {
                            Some(f) if f.is_infinite() => return Err(GiveUp),
                            Some(f) if f.is_nan() => continue,
                            Some(f) if f == f.trunc() && f.abs() < 9.0e18 => Json::Int(f as i64),
                            Some(f) => Json::Float(f),
                            None => continue,
                        }
                    } else if INTEGER.contains(&k) {
                        match py_int(&r)? {
                            Some(i) => Json::Int(i),
                            None => continue,
                        }
                    } else {
                        r
                    };
                    if k == "pattern" && !matches!(r, Json::Str(_)) {
                        continue;
                    }
                    set(&mut out, k, r);
                } else {
                    let literal = intrinsics || (k == "cfnContext" && matches!(v.get("functions"), Some(Json::Arr(a)) if a.is_empty()));
                    set(&mut out, k, resolve(v, root, literal)?);
                }
            }
            Ok(Json::Obj(out))
        }
        Json::Arr(a) => Ok(Json::Arr(a.iter().map(|x| resolve(x, root, intrinsics)).collect::<Result<_, _>>()?)),
        other => Ok(other.clone()),
    }
}

/// A key of the gathered object, or of a path written back (no position of its own: found again in the template).
fn seg(key: &str, value: Node) -> Seg<'static> {
    // the key spans what its value spans: `key_position` reads it as having no position of its own
    let key = Node { start: value.start, end: value.end, ..str_node(key) };
    Seg::Key(leak((key, value)))
}

/// `_validate_gathered`.
fn validate<'t>(v: &Validator, schema: &Json, entries: &[(String, Entry, Option<String>)], ctx: &Ctx<'t>, out: &mut Vec<VError<'t>>) -> Result<(), GiveUp> {
    let gathered = Node {
        kind: Kind::Map(entries.iter().map(|(name, e, _)| (str_node(name), Node { kind: Kind::Map(e.iter().map(|(k, val, _)| (str_node(k), val.clone())).collect()), start: Pos::default(), end: Pos::default() })).collect()),
        start: Pos::default(),
        end: Pos::default(),
    };
    let root = json_of(&py(&gathered)).ok_or(GiveUp)?;
    let resolved = resolve(schema, &root, false)?;
    let gathered: &'static Node = leak(gathered);
    for mut e in v.descend(Inst::of(gathered), &resolved, ctx, None, Some("schema".into()), None) {
        if e.unknown {
            continue;
        }
        let Some(Seg::Key(first)) = e.path.front().copied() else {
            out.push(e);
            continue;
        };
        let name = py(&first.0).str();
        let Some((_, props, remote)) = entries.iter().find(|(n, _, _)| *n == name) else {
            out.push(e);
            continue;
        };
        let mut real: Vec<Seg<'t>> = Vec::new();
        let second = e.path.get(1).copied();
        let mapped = second.and_then(|s| {
            let key = match s {
                Seg::Key(kv) => py(&kv.0).str(),
                Seg::Index(i) => i.to_string(),
            };
            props.iter().find(|(k, _, _)| *k == key).map(|(_, _, p)| (p.clone(), s))
        });
        let skip = match mapped {
            Some((parts, s)) => {
                let last = match s {
                    Seg::Key(kv) => kv.1.clone(),
                    Seg::Index(_) => str_node(""),
                };
                let n = parts.len();
                for (i, p) in parts.iter().enumerate() {
                    real.push(seg(p, if i + 1 == n { last.clone() } else { str_node("") }));
                }
                2
            }
            None => 1,
        };
        real.extend(e.path.iter().skip(skip).copied());
        match remote {
            Some(rn) => {
                let mut full = vec![seg("Resources", str_node("")), seg(rn, str_node("")), seg("Properties", gathered.get(&name).cloned().unwrap_or_else(|| str_node("")))];
                full.extend(real);
                e.path_override = Some(full.into_boxed_slice());
                e.path.clear();
            }
            None => e.path = real.into_iter().collect(),
        }
        out.push(e);
    }
    Ok(())
}

/// `_combine_gathered`: [`validate`] for each combination of the values found whose conditions can hold together.
fn combine<'t>(v: &Validator, schema: &Json, entries: &[(String, Found, Option<String>)], ctx: &Ctx<'t>, out: &mut Vec<VError<'t>>) -> Result<(), GiveUp> {
    let mut combos: Vec<(Vec<&Node>, Pins)> = vec![(Vec::new(), Vec::new())];
    for (_, values, _) in entries.iter().flat_map(|(_, e, _)| e) {
        let mut next = Vec::new();
        for (chosen, pins) in &combos {
            for (value, more) in values {
                let clash = |(c, b): &(String, bool)| pins.iter().any(|(d, x)| c == d && b != x);
                if !more.iter().any(clash) {
                    let new = more.iter().filter(|m| !pins.contains(m)).cloned();
                    next.push((chosen.iter().copied().chain([value]).collect(), pins.iter().cloned().chain(new).collect()));
                }
            }
        }
        combos = next;
    }
    for (chosen, pins) in combos {
        if !pins.is_empty() && !possible(&pins, ctx)? {
            continue;
        }
        // the values are checked under the conditions that chose them: a list they hold is split under the same ones
        let under = if pins.is_empty() { ctx.clone() } else { crate::rules_resources::assume(ctx, pins.iter().map(|(c, v)| (c.as_str(), *v))) };
        let mut chosen = chosen.into_iter();
        let one: Vec<(String, Entry, Option<String>)> = entries.iter().map(|(n, e, r)| (n.clone(), e.iter().zip(chosen.by_ref()).map(|((k, _, p), v)| (k.clone(), v.clone(), p.clone())).collect(), r.clone())).collect();
        validate(v, schema, &one, &under, out)?;
    }
    Ok(())
}

/// The `cfnGather` keyword.
pub fn cfn_gather<'t>(v: &Validator, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let mut out = Vec::new();
    match run(v, s, inst, ctx, &mut out) {
        Ok(()) => out,
        Err(GiveUp) => Vec::new(),
    }
}

fn run<'t>(v: &Validator, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>, out: &mut Vec<VError<'t>>) -> Result<(), GiveUp> {
    let empty = Json::Obj(Vec::new());
    let spec = s.get("gather").unwrap_or(&empty);
    let schema = s.get("schema").unwrap_or(&empty);
    let local: Vec<(&String, &Json)> = spec.entries().iter().filter(|(_, e)| e.get("reference").is_none()).map(|(k, e)| (k, e)).collect();
    let remote: Vec<(&String, &Json)> = spec.entries().iter().filter(|(_, e)| e.get("reference").is_some()).map(|(k, e)| (k, e)).collect();
    let locals = |pins: &Pins| -> Result<Vec<(String, Found, Option<String>)>, GiveUp> {
        local.iter().map(|(name, e)| Ok(((*name).clone(), gather_props(e, inst.node, None, pins, ctx)?, None))).collect()
    };
    let Some((primary, pspec)) = remote.first() else {
        if !local.is_empty() {
            let entries = locals(&Vec::new())?;
            combine(v, schema, &entries, ctx, out)?;
        }
        return Ok(());
    };
    let Some(Seg::Key(res)) = ctx.path.first().copied().filter(|p| p.is("Resources")) else { return Err(GiveUp) };
    let resources = &res.1;
    let mut refs = Vec::new();
    walk(Some(inst.node), &to_path(pspec.get("reference").and_then(Json::as_str).unwrap_or_default()), &Vec::new(), ctx, &mut refs)?;
    for (value, pins) in refs {
        let Some(value) = value else { continue };
        let Some(name) = reference(value) else {
            if value.is_map() {
                continue;
            }
            let entries = locals(&pins)?;
            combine(v, schema, &entries, ctx, out)?;
            continue;
        };
        let Some(t) = resource_type(resources, &name) else { continue };
        if !matches_filter(Some(&t), pspec) {
            continue;
        }
        // every resource each other remote reference can select (`_resolve_remote`; none: left out), and each combination
        let mut targets: Vec<Vec<(String, Option<Target>)>> = vec![Vec::new()];
        for (n, spec) in &remote {
            let hits: Vec<Option<Target>> = if n == primary {
                vec![Some((name.clone(), t.clone(), pins.clone()))]
            } else {
                let mut found = Vec::new();
                walk(Some(inst.node), &to_path(spec.get("reference").and_then(Json::as_str).unwrap_or_default()), &pins, ctx, &mut found)?;
                let hits: Vec<_> = found.into_iter().filter_map(|(x, p)| Some((x.and_then(reference)?, p))).filter_map(|(rn, p)| resource_type(resources, &rn).filter(|rt| matches_filter(Some(rt), spec)).map(|rt| Some((rn, rt, p)))).collect();
                if hits.is_empty() { vec![None] } else { hits }
            };
            targets = targets.iter().flat_map(|c| hits.iter().map(move |h| c.iter().cloned().chain([((*n).clone(), h.clone())]).collect())).collect();
        }
        for combination in targets {
            let mut entries = locals(&pins)?;
            for (n, target) in combination {
                let Some((rn, rt, p)) = target else { continue };
                let spec = spec.get(&n).unwrap_or(&empty);
                entries.push((n, gather_props(spec, inst.node, Some((resources, &rn, Some(&rt))), &p, ctx)?, Some(rn)));
            }
            combine(v, schema, &entries, ctx, out)?;
        }
    }
    Ok(())
}

/// `err.instance` of an error moved to a referenced resource: the value its `path_override` ends at. An error of a
/// group keyword, or of one reached through `then`/`else` at that same value, sees the scenario instance
/// (`build_instance_from_scenario`: null items and `{"Ref": "AWS::NoValue"}` left out of lists; pc_74).
pub fn instance<'t>(path: &[Seg<'t>], schema_path: &std::collections::VecDeque<String>) -> Py<'t> {
    let mut cur: Option<&'t Node> = None;
    for s in path {
        cur = match s {
            Seg::Key(kv) => Some(&kv.1),
            Seg::Index(i) => cur.and_then(|c| c.items().get(*i)),
        };
    }
    let Some(node) = cur else { return Py::None };
    let mut back = schema_path.iter().rev().map(String::as_str);
    let in_place = |s: &&str| matches!(*s, "then" | "else" | "allOf" | "anyOf" | "oneOf" | "not") || s.parse::<usize>().is_ok();
    let flat = back.next().is_some_and(crate::schema::is_group) || back.take_while(in_place).any(|s| matches!(s, "then" | "else"));
    if flat { Inst { node, flat: true, novalue: true, scenario: None }.py() } else { py(node) }
}
