//! The intrinsic-function keywords of the schema engine (`fn_*` in cfn-lint's `rules/functions`, all `BaseFn`), which
//! run where a schema validates a value that is a function: E1020 (`Ref.ref`).
//!
//! Left silent rather than guessed: the resolution of a function's value (`BaseFn.resolve`, W1030), the child rules a
//! `Ref` hands its value to (W2010 and keyword rules), templates with `AWS::LanguageExtensions` (functions are allowed
//! inside `Ref` there), with module or SAM resources (`context.module_names` turns the check into an `anyOf`), or with a
//! `Parameters`/`Resources` key that is not a string.
use crate::load::{Node, py_repr, py_str};
use crate::schema::{Ctx, Hooks, Inst, Json, Py, Seg, VError, Validator, equal, is_function, parse_json, py};
use std::cell::RefCell;
use std::collections::HashMap;

/// Ported, off by default until 0 extra on every corpus (see `rules::unproven`).
pub const UNPROVEN: [&str; 0] = [];
/// 0 extra on the fixtures, the public templates and the 11,921 mutants (cfn-lint 1.61.0); listed in `rules::IMPLEMENTED`.
pub const PROVEN: [&str; 19] = ["E3028", "E3009", "E1030", "E1031", "E1040", "E1041", "E1028", "E1033", "E1010", "E1011", "E1015", "E1016", "E1017", "E1018", "E1019", "E1020", "E1021", "E1022", "E1024"];

pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

const PSEUDO_SINGLE: [&str; 6] = ["AWS::AccountId", "AWS::Partition", "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix"];
const PSEUDO_SORTED: [&str; 8] = ["AWS::AccountId", "AWS::NoValue", "AWS::NotificationARNs", "AWS::Partition", "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix"];

/// `VALID_PARAMETER_TYPES_LIST`: the parameter types a `Ref` turns into a list.
fn list_type(t: &str) -> bool {
    let inner = t.strip_prefix("AWS::SSM::Parameter::Value<").and_then(|r| r.strip_suffix('>')).unwrap_or(t);
    inner == "CommaDelimitedList"
        || inner.strip_prefix("List<").and_then(|r| r.strip_suffix('>')).is_some_and(|x| ["Number", "String"].contains(&x) || (single_aws(x) && x != "AWS::EC2::KeyPair::KeyName" && x != "AWS::SSM::Parameter::Name"))
}

/// `VALID_PARAMETER_TYPES_SINGLE`: the scalar parameter types.
pub(crate) fn single_type(t: &str) -> bool {
    let inner = t.strip_prefix("AWS::SSM::Parameter::Value<").and_then(|r| r.strip_suffix('>'));
    match inner {
        Some(x) => ["Number", "String"].contains(&x) || single_aws(x),
        None => ["Number", "String"].contains(&t) || single_aws(t),
    }
}

fn single_aws(t: &str) -> bool {
    [
        "AWS::EC2::AvailabilityZone::Name",
        "AWS::EC2::Image::Id",
        "AWS::EC2::Instance::Id",
        "AWS::EC2::KeyPair::KeyName",
        "AWS::EC2::SecurityGroup::GroupName",
        "AWS::EC2::SecurityGroup::Id",
        "AWS::EC2::Subnet::Id",
        "AWS::EC2::VPC::Id",
        "AWS::EC2::Volume::Id",
        "AWS::Route53::HostedZone::Id",
        "AWS::SSM::Parameter::Name",
    ]
    .contains(&t)
}

/// What cfn-lint's `create_context_for_template` keeps for `Ref`: parameters (name, `Type`) and resources that are
/// mappings with a string `Type`, in template order.
#[derive(Clone, Default)]
struct Targets {
    parameters: Vec<(String, String)>,
    resources: Vec<String>,
    /// `context.module_names`: resources whose type ends `::MODULE` or starts `AWS::Serverless::`; each adds a
    /// `{"pattern": "^name.+"}` beside the enum of `refs` (an `anyOf`).
    modules: Vec<String>,
    /// (name, `Type`) of the resources, for `Sub._is_sam_stage_ref`.
    types: Vec<(String, String)>,
    /// No `regions` in the template's cfn-lint config: the check runs in us-east-1 alone.
    default_region: bool,
    /// Security groups by name: `Properties/VpcId` set (`RefFormat._filter_schema`); `None` when unclear.
    sg_vpc: Vec<(String, Vpc)>,
    /// Parameters with `NoEcho` (`Parameter.no_echo`).
    no_echo: Vec<String>,
}

thread_local! {
    /// Shared (`Rc`): every function check reads it, and a copy per check made big templates quadratic (09/12).
    static TARGETS: RefCell<Option<std::rc::Rc<Targets>>> = const { RefCell::new(None) };
    /// `cfn.is_cdk_template()`, read by `SubNotJoin.validate` (I1022, a child of `Fn::Join`).
    static CDK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static MAPS: RefCell<Maps> = const { RefCell::new(Maps { maps: Vec::new(), is_transform: false }) };
    /// The template's `Mappings` as written and whether any key starts `Fn::ForEach`, for the language extensions
    /// transform's own `Fn::FindInMap` resolution ([`lang_find_in_map`]).
    static LANG: RefCell<(Option<Node>, bool)> = const { RefCell::new((None, false)) };
}

/// `context.mappings` (`Mappings`/`Map`/`_MappingSecondaryKey.create_from_dict`): string keys only, `Fn::Transform`
/// sets `is_transform`; a second-level key counts only with a string, list or number value.
struct Maps {
    maps: Vec<(String, Maps)>,
    is_transform: bool,
}

fn maps_of(n: Option<&Node>, depth: u8) -> Maps {
    let mut m = Maps { maps: Vec::new(), is_transform: false };
    for (k, v) in n.filter(|n| n.is_map()).map(Node::entries).unwrap_or_default() {
        match py(k) {
            Py::Str(k) if k == "Fn::Transform" => m.is_transform = true,
            Py::Str(k) if depth < 2 => m.maps.push((k.into_owned(), maps_of(Some(v), depth + 1))),
            Py::Str(k) if matches!(py(v), Py::Str(_) | Py::Int(_) | Py::BigInt(_) | Py::Bool(_) | Py::Float(_) | Py::List(_)) => m.maps.push((k.into_owned(), Maps { maps: Vec::new(), is_transform: false })),
            _ => {}
        }
    }
    m
}

/// The exception `value[0] != ""` then `value[1]` raise in `SubNotJoin.validate` (`None`: no exception, or a value
/// whose Python behaviour is not modelled: a date, a mapping with a key equal to 0).
fn join_raise(v: &Node) -> Option<String> {
    let s = |t: &str| Some(format!("'{t}' object is not subscriptable"));
    match py(v) {
        Py::Dict(e) => e.iter().all(|(k, _)| !matches!(k, Py::Int(0) | Py::Bool(false)) && !matches!(k, Py::Float(f) if *f == 0.0)).then(|| "0".into()),
        Py::Int(_) | Py::BigInt(_) => s("int"),
        Py::Bool(_) => s("bool"),
        Py::Float(_) => s("float"),
        Py::None => s("NoneType"),
        Py::Str(t) if t.is_empty() => Some("string index out of range".into()),
        Py::List(i) if i.is_empty() || i.len() == 1 && matches!(&i[0], Py::Str(t) if t.is_empty()) => Some("list index out of range".into()),
        _ => None,
    }
}

pub fn all_regions() -> Vec<String> {
    REGIONS.split_whitespace().map(str::to_string).collect()
}

/// `cfnlint.helpers.REGIONS` (same list as `cli::REGIONS`).
const REGIONS: &str = " af-south-1 ap-east-1 ap-east-2 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7 ca-west-1 ca-central-1 cn-north-1 cn-northwest-1 eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-1 eu-west-2 eu-west-3 il-central-1 me-south-1 me-central-1 mx-central-1 sa-east-1 us-east-1 us-east-2 us-gov-east-1 us-gov-west-1 us-west-1 us-west-2 us-iso-east-1 us-iso-west-1 us-isob-east-1 us-isob-west-1 us-isof-east-1 us-isof-south-1 eu-isoe-west-1 eusc-de-east-1 ";

/// The errors `find_in_map` (`_resolvers_cfn.py`) hands `FindInMap.resolve` for literal arguments; a function among
/// them (a parameter's values, a nested resolution) or a `DefaultValue` is left silent rather than half-resolved.
fn has_for_each(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| k.as_str().is_some_and(|k| k.starts_with("Fn::ForEach")) || has_for_each(v)) || n.items().iter().any(has_for_each)
}

/// What the language extensions transform does with an `Fn::FindInMap` (`_Transform._walk`, `_ForEachValueFnFindInMap`
/// with `only_params` and no default on failure): `Some(true)` when it resolves it to a scalar or a list (the function is
/// gone, nothing to report), `Some(false)` when it leaves it as written (the rule checks it as without the transform),
/// `None` where this port is not sure (left silent).
fn lang_find_in_map(items: &[Node]) -> Option<bool> {
    let (mappings, for_each) = LANG.with(|l| l.borrow().clone());
    if for_each {
        return None;
    }
    // `_ForEachValue.create` of the first three values: a scalar, or a one-key `Ref`/`Fn::FindInMap`/`Fn::If`;
    // anything else raises `_TypeError` and the transform leaves the function as written. `None` here is a `Ref` in
    // the top-level key (it cannot resolve with `only_params`)
    if !(3..=4).contains(&items.len()) {
        return Some(false);
    }
    // `_FnFindInMapDefaultValue`: anything but `{DefaultValue: ...}` raises (pc-3030 lo/003313: a dynamic reference)
    if items.get(3).is_some_and(|d| !matches!(d.entries(), [(k, _)] if k.as_str() == Some("DefaultValue"))) {
        return Some(false);
    }
    let mut vals: Vec<Option<Node>> = Vec::new();
    let mut unsure = false;
    let mut second_if = false;
    for (i, n) in items[..3].iter().enumerate() {
        match py(n) {
            Py::Str(_) | Py::Int(_) | Py::Float(_) | Py::Bool(_) => vals.push(Some(n.clone())),
            Py::BigInt(_) | Py::None => unsure = true,
            _ if n.is_seq() => return Some(false),
            _ => {
                let [(k, _)] = n.entries() else { return Some(false) };
                match k.as_str() {
                    Some("Ref") if i == 1 => vals.push(None),
                    // `_ForEachValueFnIf.value` always raises: the second-level key never resolves (pc-3030 lo/003631)
                    Some("Fn::If") if i == 2 => second_if = true,
                    Some("Ref" | "Fn::FindInMap" | "Fn::If") => unsure = true,
                    _ => return Some(false),
                }
            }
        }
    }
    if second_if && items.len() == 3 {
        return Some(false);
    }
    if unsure || items.len() == 4 {
        return None;
    }
    // Python dict lookups: `==` between the key and the value (1 == 1.0 == True)
    let same = |k: &Node, key: &Node| equal(&py(k), &py(key));
    let get = |m: &Node, key: &Node| -> Option<Node> { m.entries().iter().rev().find(|(k, _)| same(k, key)).map(|(_, v)| v.clone()) };
    let has = |m: &Node, key: &Node| m.is_map() && m.entries().iter().any(|(k, _)| same(k, key));
    let is_str = |n: &Node| matches!(py(n), Py::Str(_));
    // `cfn.template.get("Mappings", {})`: not a mapping makes every lookup raise, the function stays
    let Some(maps) = mappings else { return Some(false) };
    if !maps.is_map() {
        return Some(false);
    }
    // duplicate keys keep the first place with the last value in Python: not followed
    let keys: Vec<&Node> = maps.entries().iter().map(|(k, _)| k).collect();
    if keys.iter().enumerate().any(|(i, k)| keys[..i].iter().any(|x| same(x, k))) {
        return None;
    }
    let name = vals[0].clone()?;
    let mut top = vals[1].clone();
    let second = vals[2].clone()?;
    let mut mapping = get(&maps, &name);
    if mapping.is_none() && let Some(t) = top.as_ref().filter(|t| is_str(t)) {
        mapping = maps.entries().iter().find(|(_, v)| has(v, t)).map(|(_, v)| v.clone());
    }
    if mapping.is_none() && is_str(&second) {
        // the inner loop breaks at the first key, the outer one runs on: the last mapping that matches wins
        for (_, mv) in maps.entries() {
            if let Some((k1, _)) = mv.entries().iter().find(|(_, kv)| has(kv, &second)).filter(|_| mv.is_map()) {
                top = Some(k1.clone());
                mapping = Some(mv.clone());
            }
        }
    }
    // `if mapping:` (an empty mapping or a falsy value: unresolved)
    let Some(mapping) = mapping.filter(|m| !(m.is_map() && m.entries().is_empty()) && !matches!(py(m), Py::None | Py::Bool(false))) else { return Some(false) };
    // a truthy value that is not a mapping: `.get`/`.items` raise, the function stays
    if !mapping.is_map() {
        return Some(false);
    }
    if top.is_none() {
        let mut max_length: i64 = -1;
        for (k, v) in mapping.entries() {
            if has(v, &second) {
                let found = get(v, &second)?;
                if found.is_seq() && (found.items().len() as i64) <= max_length {
                    continue;
                }
                top = Some(k.clone());
                if found.is_seq() {
                    max_length = found.items().len() as i64;
                }
            }
        }
    }
    let Some(top) = top else { return Some(false) };
    let Some(level) = get(&mapping, &top) else { return Some(false) };
    if !level.is_map() {
        return Some(false);
    }
    let Some(value) = get(&level, &second) else { return Some(false) };
    Some(!matches!(py(&value), Py::None) && !value.is_map())
}

fn find_in_map<'t>(entry: &'t (Node, Node)) -> Vec<VError<'t>> {
    let items = if entry.1.is_seq() { entry.1.items() } else { return Vec::new() };
    // language extensions: the transform resolves some `Fn::FindInMap`s first ([`lang_find_in_map`]); those it leaves
    // are checked as without it (Linux lot 3022 lo/002985: no mapping at all)
    let lang = TRANSFORMS.with(|t| t.borrow().iter().any(|n| n == "AWS::LanguageExtensions"));
    if lang && lang_find_in_map(items) != Some(false) {
        return Vec::new();
    }
    if !(3..=4).contains(&items.len()) || items.get(3).is_some_and(|o| o.is_map() && o.get("DefaultValue").is_some()) {
        return Vec::new();
    }
    let err = |i: usize, m: String| {
        let mut e = VError::new(m);
        e.path.extend([Seg::Key(entry), Seg::Index(i)]);
        vec![e]
    };
    let pseudo = |n: &Node| match crate::schema::is_function(&Inst::of(n)) {
        Some(("Ref", v)) => str_of(v).filter(|v| PSEUDO_SORTED.contains(&v.as_str())),
        _ => None,
    };
    // 13/12: under the language extensions `resolve_value` turns a key written as `Fn::ToJsonString` of a literal
    // into `json.dumps(value, separators=(",", ":"))` before the lookup (pc-3117 lo/003442: `{"To": "Json"}`); a
    // function inside the argument is not resolved here (left silent)
    let key = |n: &Node| match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        Py::Int(i) => Some(i.to_string()),
        _ if lang => match n.entries() {
            // only an object or list with no function anywhere inside: a string argument fails `Fn::ToJsonString`'s own
            // schema (pc-205 lo/010171), a nested function may resolve to nothing (pc-213 lo/010896 `Fn::Split`)
            // (an empty list or mapping fails `minItems`/`minProperties` first, E1031, and is no key: pc-3108 lo/005811)
            [(k, v)] if k.as_str() == Some("Fn::ToJsonString") && (v.is_map() && !v.entries().is_empty() || v.is_seq() && !v.items().is_empty()) && !has_function(v) => {
                Some(crate::transform::json_compact(v))
            }
            [(k, v)] if k.as_str() == Some("Fn::Sub") => sub_literal(v),
            _ => None,
        },
        _ => None,
    };
    let names = |m: &Maps| format!("[{}]", m.maps.iter().map(|(k, _)| py_repr(k)).collect::<Vec<_>>().join(", "));
    MAPS.with(|maps| {
        let maps = maps.borrow();
        if maps.maps.is_empty() {
            return if maps.is_transform { Vec::new() } else { err(0, format!("{} is not one of []", py(&items[0]).repr())) };
        }
        let (Some(name), None) = (str_of(&items[0]), pseudo(&items[0])) else { return Vec::new() };
        let Some((_, map)) = maps.maps.iter().find(|(k, _)| *k == name) else { return err(0, format!("{} is not one of {}", py_repr(&name), names(&maps))) };
        if map.is_transform || pseudo(&items[2]).is_some() {
            return Vec::new();
        }
        if let Some(v) = pseudo(&items[1]) {
            let Some(second) = str_of(&items[2]) else { return Vec::new() };
            let tops: Vec<&Maps> = map.maps.iter().filter(|(k, _)| match v.as_str() {
                "AWS::AccountId" => k.trim_end_matches('\n').len() == 12 && k.len() <= 13 && k.trim_end_matches('\n').bytes().all(|b| b.is_ascii_digit()),
                "AWS::Region" => REGIONS.contains(&format!(" {k} ")),
                _ => true,
            }).map(|(_, m)| m).collect();
            return if tops.is_empty() {
                err(1, format!("{} is not a first level key for mapping {}", py(&items[1]).repr(), py_repr(&name)))
            } else if !tops.iter().any(|m| m.maps.iter().any(|(k, _)| *k == second)) {
                err(2, format!("{} is not a second level key when {} is resolved for mapping {}", py(&items[2]).repr(), py(&items[1]).repr(), py_repr(&name)))
            } else {
                Vec::new()
            };
        }
        let Some(top) = key(&items[1]) else { return Vec::new() };
        let Some((_, sec)) = map.maps.iter().find(|(k, _)| *k == top) else { return err(1, format!("{} is not one of {} for mapping {}", py_repr(&top), names(map), py_repr(&name))) };
        let Some(second) = key(&items[2]).filter(|_| !top.is_empty() && !sec.is_transform) else { return Vec::new() };
        if sec.maps.iter().any(|(k, _)| *k == second) { Vec::new() } else { err(2, format!("{} is not one of {} for mapping {} and key {}", py_repr(&second), names(sec), py_repr(&name), py_repr(&top))) }
    })
}

/// A `Ref`, `Condition` or `Fn::*` key anywhere inside `n`.
fn has_function(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| k.as_str().is_some_and(|k| k == "Ref" || k == "Condition" || k.starts_with("Fn::")) || has_function(v))
        || n.items().iter().any(has_function)
}

/// `Fn::Sub` that resolves to exactly one string from literals alone (pc-3117 lo/005108, 000369): the short form with no
/// `${...}`, or the list form whose every `${name}` is a key of the variable map holding a plain string. A pseudo
/// parameter, a template parameter, a `${!...}` escape or a function value can yield several values: `None` (silent).
fn sub_literal(v: &Node) -> Option<String> {
    let (text, vars) = match py(v) {
        Py::Str(s) => (s.into_owned(), None),
        _ if v.is_seq() && v.items().len() == 2 && v.items()[1].is_map() => (str_of(&v.items()[0])?, Some(&v.items()[1])),
        _ => return None,
    };
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 2..];
        if tail.starts_with('!') {
            return None;
        }
        let j = tail.find('}')?;
        let name = &tail[..j];
        let val = vars?.entries().iter().rev().find(|(k, _)| k.as_str() == Some(name)).map(|(_, x)| x)?;
        let Py::Str(x) = py(val) else { return None };
        out.push_str(&x);
        rest = &tail[j + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn str_of(n: &Node) -> Option<String> {
    match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        _ => None,
    }
}

/// `_init_parameters`/`_init_resources`: the entries whose value is a mapping with a string `Type`.
fn typed(section: Option<&Node>) -> Option<Vec<(String, String)>> {
    let Some(section) = section else { return Some(Vec::new()) };
    if !section.is_map() {
        return Some(Vec::new());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in section.entries() {
        let name = str_of(k)?;
        let t = v.is_map().then(|| v.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == "Type"))).flatten().and_then(|(_, t)| str_of(t));
        out.retain(|(n, _)| *n != name);
        if let Some(t) = t {
            out.push((name, t));
        }
    }
    Some(out)
}

/// `_inject_sam_implicit_resources`: the resources SAM would generate, appended when their name is free. `None` (left
/// silent) when a name would need Python's `str` of a non-string key.
fn sam_implicit(section: Option<&Node>, out: &mut Vec<(String, String)>) -> Option<()> {
    let Some(section) = section.filter(|s| s.is_map()) else { return Some(()) };
    let inject = |out: &mut Vec<(String, String)>, name: String, t: &str| {
        if !out.iter().any(|(n, _)| *n == name) {
            out.push((name, t.to_string()));
        }
    };
    let (mut rest, mut http) = (false, false);
    let last = |m: &Node, key: &str| -> Option<Node> { m.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key)).map(|(_, v)| v.clone()) };
    for (k, v) in section.entries() {
        if !v.is_map() {
            continue;
        }
        let id = str_of(k)?;
        let t = last(v, "Type").and_then(|t| str_of(&t));
        let props = last(v, "Properties").filter(Node::is_map);
        let has = |key: &str| props.as_ref().is_some_and(|p| last(p, key).is_some());
        let get = |key: &str| props.as_ref().and_then(|p| last(p, key));
        let function = t.as_deref() == Some("AWS::Serverless::Function");
        if (function || t.as_deref() == Some("AWS::Serverless::StateMachine")) && !has("Role") {
            inject(out, format!("{id}Role"), "AWS::IAM::Role");
        }
        if function {
            if has("AutoPublishAlias") || has("DeploymentPreference") {
                inject(out, format!("{id}.Version"), "AWS::Lambda::Version");
                inject(out, format!("{id}.Alias"), "AWS::Lambda::Alias");
            }
            if has("FunctionUrlConfig") {
                inject(out, format!("{id}Url"), "AWS::Lambda::Url");
            }
            // cfn-lint 1.63: CodeDeploy resources only for a `DeploymentPreference` mapping whose `Enabled` is absent
            // or exactly `true` (`dp.get("Enabled", True) is True`); 1.61 also took an absent one
            let dp = get("DeploymentPreference").filter(Node::is_map);
            if let Some(d) = &dp
                && last(d, "Enabled").is_none_or(|e| matches!(py(&e), Py::Bool(true)))
            {
                inject(out, "ServerlessDeploymentApplication".into(), "AWS::CodeDeploy::Application");
                inject(out, format!("{id}DeploymentGroup"), "AWS::CodeDeploy::DeploymentGroup");
                if last(d, "Role").is_none() {
                    inject(out, "CodeDeployServiceRole".into(), "AWS::IAM::Role");
                }
            }
            if let Some(events) = get("Events").filter(Node::is_map) {
                let mut seen: Vec<String> = Vec::new();
                for (ek, ev) in events.entries() {
                    let name = str_of(ek)?;
                    if ev.is_map() && !seen.contains(&name) {
                        seen.push(name.clone());
                        inject(out, format!("{id}{name}Permission"), "AWS::Lambda::Permission");
                    }
                }
            }
        }
        if (function || t.as_deref() == Some("AWS::Serverless::StateMachine"))
            && let Some(events) = get("Events").filter(Node::is_map)
        {
            for (_, ev) in events.entries() {
                if !ev.is_map() {
                    continue;
                }
                let et = last(ev, "Type");
                let ep = last(ev, "Properties");
                let lacks = |key: &str| ep.as_ref().is_none_or(|p| !p.is_map() || last(p, key).is_none());
                match et.as_ref().and_then(str_of).as_deref() {
                    Some("Api") if lacks("RestApiId") => rest = true,
                    Some("HttpApi") if lacks("ApiId") => http = true,
                    _ => {}
                }
            }
        }
        if t.as_deref() == Some("AWS::Serverless::Api") {
            inject(out, format!("{id}Stage"), "AWS::ApiGateway::Stage");
            if has("Domain") {
                inject(out, format!("{id}DomainName"), "AWS::ApiGateway::DomainName");
            }
            if has("Auth") {
                inject(out, format!("{id}UsagePlan"), "AWS::ApiGateway::UsagePlan");
            }
        }
        if t.as_deref() == Some("AWS::Serverless::HttpApi") {
            inject(out, format!("{id}Stage"), "AWS::ApiGatewayV2::Stage");
        }
    }
    if rest {
        inject(out, "ServerlessRestApi".into(), "AWS::Serverless::Api");
        inject(out, "ServerlessRestApiStage".into(), "AWS::ApiGateway::Stage");
    }
    if http {
        inject(out, "ServerlessHttpApi".into(), "AWS::Serverless::HttpApi");
        inject(out, "ServerlessHttpApiStage".into(), "AWS::ApiGatewayV2::Stage");
    }
    Some(())
}

/// `dynamicValidation: {context: refs}` for the string `name` once the enum of `refs` failed: with module names it is
/// an `anyOf` (no error when a `^module.+` pattern matches); `None` when a pattern does not compile (cfn-lint raises).
fn refs_any_of<'t>(t: &Targets, name: &str, refs: &[&str]) -> Option<Option<(String, Vec<VError<'t>>)>> {
    refs_any_of_shown(t, &py_repr(name), name, refs)
}

/// [`refs_any_of`] for a value shown as `shown` (an integer prints bare; the patterns meet its text).
fn refs_any_of_shown<'t>(t: &Targets, shown: &str, name: &str, refs: &[&str]) -> Option<Option<(String, Vec<VError<'t>>)>> {
    let list: Vec<String> = refs.iter().map(|r| py_repr(r)).collect();
    let enum_msg = format!("{shown} is not one of [{}]", list.join(", "));
    if t.modules.is_empty() {
        return Some(Some((enum_msg, Vec::new())));
    }
    let mut context = vec![VError::new(enum_msg)];
    context[0].keyword = Some("enum".into());
    for m in &t.modules {
        let pattern = format!("^{m}.+");
        if crate::pyre::Regex::new(&pattern).ok()?.search(name) {
            return Some(None);
        }
        let mut e = VError::new(format!("{} does not match {}", py_repr(name), py_repr(&pattern)));
        e.keyword = Some("pattern".into());
        context.push(e);
    }
    Some(Some((format!("{shown} is not valid under any of the given schemas"), context)))
}

/// Read the template once, before E1001 walks it.
pub fn prepare(template: &Node) {
    // `has_serverless_transform`: the exact name in `ensure_list(Transform)`
    let transform = template.get("Transform").is_some_and(|x| if x.is_seq() { x.items().iter().any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")) } else { x.as_str() == Some("AWS::Serverless-2016-10-31") });
    crate::rules_fnval::set_sam(transform);
    crate::resolve::prepare(template);
    let default_region = template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("regions")).is_none();
    let targets = (|| {
        let parameters = typed(template.get("Parameters"))?;
        let mut resources = typed(template.get("Resources"))?;
        if transform {
            sam_implicit(template.get("Resources"), &mut resources)?;
        }
        let modules = resources.iter().filter(|(_, t)| t.ends_with("::MODULE") || t.starts_with("AWS::Serverless::")).map(|(n, _)| n.clone()).collect();
        Some(Targets { parameters, resources: resources.iter().map(|(n, _)| n.clone()).collect(), modules, types: resources, default_region, sg_vpc: sg_vpc(template.get("Resources")), no_echo: no_echo_names(template.get("Parameters")) })
    })();
    TARGETS.with(|t| *t.borrow_mut() = targets.map(std::rc::Rc::new));
    let cdk = template.get("Resources").filter(|r| r.is_map()).is_some_and(|r| r.entries().iter().any(|(k, v)| py_str(k) == "CDKMetadata" || v.is_map() && (v.get("Type").and_then(str_of).as_deref() == Some("AWS::CDK::Metadata") || v.get("Metadata").is_some_and(|m| m.is_map() && m.get("aws:cdk:path").is_some()))));
    CDK.with(|c| c.set(cdk));
    MAPS.with(|m| *m.borrow_mut() = maps_of(template.get("Mappings"), 0));
    LANG.with(|l| *l.borrow_mut() = (template.get("Mappings").cloned(), has_for_each(template)));
    let names = template.get("Transform").map(|x| if x.is_seq() { x.items().iter().filter_map(str_of).collect() } else { str_of(x).into_iter().collect() }).unwrap_or_default();
    TRANSFORMS.with(|t| *t.borrow_mut() = names);
}

/// The parameters `Parameter.no_echo` is set for: `NoEcho in ["true", "True", "TRUE", True]` (1 equals `True` in Python).
/// `Parameter.__post_init__` returns before it reads `NoEcho` of a type that starts with `AWS::SSM::Parameter::`.
fn no_echo_names(parameters: Option<&Node>) -> Vec<String> {
    let ssm = |p: &Node| p.get("Type").and_then(str_of).is_some_and(|t| t.starts_with("AWS::SSM::Parameter::"));
    let on = |p: &Node| p.is_map() && !ssm(p) && p.get("NoEcho").map(py).is_some_and(|x| matches!(&x, Py::Str(s) if matches!(&**s, "true" | "True" | "TRUE")) || equal(&x, &Py::Int(1)) || matches!(x, Py::Bool(true)));
    parameters.map(Node::entries).unwrap_or_default().iter().filter(|(_, p)| on(p)).filter_map(|(k, _)| str_of(k)).collect()
}

/// W2010 (`NoEcho.validate`), the child rule `Ref.ref` runs on a name that passed its type check: a `NoEcho` parameter
/// in a resource's `Metadata`, the template's `Metadata` or `Outputs`. `key` is the plain key the error sits on.
fn no_echo<'t>(t: &Targets, name: &str, ctx: &Ctx<'t>, key: &'static (Node, Node)) -> Option<VError<'t>> {
    let place = match (ctx.path.first(), ctx.path.get(2)) {
        (Some(r), Some(m)) if r.is("Resources") && m.is("Metadata") => "in resource metadata",
        (Some(s), _) if s.is("Metadata") => "in 'Metadata'",
        (Some(s), _) if s.is("Outputs") => "in 'Outputs'",
        _ => return None,
    };
    if !t.no_echo.iter().any(|n| n == name) || !t.parameters.iter().any(|(n, _)| n == name) {
        return None;
    }
    let mut e = VError::new(format!("Don't use 'NoEcho' parameter {} {place}", py_repr(name)));
    e.path.push_back(Seg::Key(key));
    e.rule = Some("W2010");
    Some(e)
}

/// [`no_echo`] of a plain `{"Ref": name}`.
pub fn ref_no_echo<'t>(types: &[String], inst: Inst<'t>, ctx: &Ctx<'t>) -> Option<VError<'t>> {
    let t = TARGETS.with(|t| t.borrow().clone())?;
    let name = str_of(&inst.node.entries().first()?.1)?;
    if !types.is_empty() && ref_wrong_type(&t, &name, types) {
        return None;
    }
    let mut e = no_echo(&t, &name, ctx, plain_key("Ref"))?;
    e.keyword = Some("ref".into());
    Some(e)
}

/// `get_cfn_path(["Resources", id, "Properties", "VpcId"])` of every `AWS::EC2::SecurityGroup`, plainly read.
fn sg_vpc(resources: Option<&Node>) -> Vec<(String, Vpc)> {
    let Some(resources) = resources.filter(|r| r.is_map()) else { return Vec::new() };
    let mut out = Vec::new();
    for (k, v) in resources.entries() {
        let Some(name) = str_of(k) else { continue };
        if !v.is_map() || v.get("Type").and_then(str_of).as_deref() != Some("AWS::EC2::SecurityGroup") {
            continue;
        }
        let split = |n: &Node| n.entries().first().is_some_and(|(k, _)| str_of(k).as_deref() == Some("Fn::If"));
        let props = v.get("Properties");
        if v.get("Condition").is_some() || props.is_some_and(|p| split(p) || p.get("VpcId").is_some_and(split)) {
            out.push((name, Vpc::Depends(Box::new(v.clone()))));
            continue;
        }
        let vpc = match props {
            None => Some(false),
            Some(p) if p.is_map() => match p.get("VpcId") {
                None => Some(false),
                // (a null is a value for cfn-lint, `AWS::NoValue` is none)
                Some(x) if x.entries().first().is_some_and(|(k, v)| str_of(k).as_deref() == Some("Ref") && str_of(v).as_deref() == Some("AWS::NoValue")) => Some(false),
                Some(_) => Some(true),
            },
            // `Properties` that is not a mapping (a string, list, number or null) has no `VpcId` (Linux lot 3023 lo/007468)
            Some(_) => Some(false),
        };
        out.push((name, Vpc::Is(vpc)));
    }
    out
}

/// Whether a security group has a `VpcId`.
#[derive(Clone)]
enum Vpc {
    /// The same under every condition (`None`: unsure).
    Is(Option<bool>),
    /// The resource, which has a `Condition` or an `Fn::If` around `VpcId`: see [`vpc_under`].
    Depends(Box<Node>),
}

/// `cfn.get_cfn_path(["Resources", id, "Properties", "VpcId"], validator.context)`: whether some value of `VpcId` can be
/// met where the `Ref` stands, that is with the conditions pinned there, that of the group itself and those of the
/// `Fn::If`s on the way (`None`: the solver is not ported).
fn vpc_under(group: &Node, ctx: &Ctx) -> Option<bool> {
    type Pins = Vec<(String, bool)>;
    type Evolve<'a> = dyn Fn(&Pins, &str, bool) -> Option<Option<Pins>> + 'a;
    let known = crate::rules_resources::conditions()?;
    // the context with one more condition (`None` inside: `Unsatisfiable`)
    let evolve = |pins: &Pins, c: &str, v: bool| -> Option<Option<Pins>> {
        let mut next = pins.clone();
        match next.iter().find(|p| p.0 == c) {
            _ if !known.iter().any(|k| k == c) => {}
            Some(p) if p.1 != v => return Some(None),
            Some(_) => {}
            None => {
                next.push((c.to_string(), v));
                if !crate::rules_resources::satisfiable(&next)? {
                    return Some(None);
                }
            }
        }
        Some(Some(next))
    };
    fn walk(n: &Node, path: &[&str], pins: &Pins, evolve: &Evolve) -> Option<bool> {
        if let [(k, v)] = n.entries() {
            match str_of(k).as_deref() {
                Some("Fn::If") => {
                    let [c, yes, no] = v.items() else { return Some(false) };
                    let Some(c) = str_of(c) else { return Some(false) };
                    for (value, branch) in [(true, yes), (false, no)] {
                        if let Some(next) = evolve(pins, &c, value)?
                            && walk(branch, path, &next, evolve)?
                        {
                            return Some(true);
                        }
                    }
                    return Some(false);
                }
                Some("Ref") if str_of(v).as_deref() == Some("AWS::NoValue") => return Some(false),
                _ => {}
            }
        }
        let Some((key, rest)) = path.split_first() else { return Some(true) };
        n.get(key).map_or(Some(false), |v| walk(v, rest, pins, evolve))
    }
    let mut pins = crate::rules_resources::context_pins(ctx, &known)?.all;
    if let Some(c) = group.get("Condition").and_then(str_of) {
        match evolve(&pins, &c, true)? {
            Some(next) => pins = next,
            None => return Some(false),
        }
    }
    walk(group, &["Properties", "VpcId"], &pins, &evolve)
}

/// The two patterns of `FunctionFilter.filter` that send a string to `dynamicReference`/`dynamicReferenceSpaces`.
fn dyn_ref(s: &str) -> bool {
    static R: std::sync::OnceLock<(crate::pyre::Regex, crate::pyre::Regex)> = std::sync::OnceLock::new();
    let (a, b) = R.get_or_init(|| {
        let a = crate::pyre::Regex::new("^.*{{(resolve:.+)}}.*$").expect("pattern");
        let b = crate::pyre::Regex::new(r"\{\{\s+resolve\s*:\s*(?:ssm|ssm-secure|secretsmanager)\s*:").expect("pattern");
        (a, b)
    });
    a.search(s) || b.search(s)
}

fn error<'t>(entry: Option<&'t (Node, Node)>, message: String) -> VError<'t> {
    let mut e = VError::new(message);
    e.path.extend(entry.map(Seg::Key));
    e.keyword = Some("ref".into());
    e.rule = Some("E1020");
    e
}

/// E1020 `Ref.ref` on `inst` (a one-key `{"Ref": value}`); `types` is `resolve_type` of the schema it stands in for.
pub fn fn_ref<'t>(types: &[String], inst: Inst<'t>) -> Vec<VError<'t>> {
    let Some(t) = TARGETS.with(|t| t.borrow().clone()) else { return Vec::new() };
    let Some(entry) = inst.node.entries().first() else { return Vec::new() };
    let value = py(&entry.1);
    // language extensions: the expansion turns a `Ref` of a `Fn::Sub` that only names loop variables into its text,
    // and a short-form key whose value moved has no position left (src/transform.rs `dict_set`), as in cfn-lint
    // A function as the value (its keyword runs instead), or a string that `FunctionFilter` hands to the dynamic
    // reference keywords: not ported.
    // A null value is never reported by cfn-lint 1.61.0 (0 of 11,921 mutants), whatever the reason: left silent.
    if matches!(value, Py::None) || crate::schema::is_function(&Inst::of(&entry.1)).is_some() || matches!(&value, Py::Str(s) if dyn_ref(s)) {
        return Vec::new();
    }
    let Some(mut out) = ref_value(&t, entry, &entry.1) else { return Vec::new() };
    let Py::Str(name) = &value else { return out };
    if entry.1.is_map() || entry.1.is_seq() || types.is_empty() {
        return out;
    }
    if ref_wrong_type(&t, name, types) {
        let reprs: Vec<String> = types.iter().map(|t| py_repr(t)).collect();
        out.push(error(None, format!("{} is not of type {}", inst.py().repr(), reprs.join(", "))));
    }
    out
}

/// `BaseFn.validate` of the `Ref` at `entry`: `node` (its value, or one value of an `Fn::If` there) against
/// `other/functions/ref.json` without the language extensions, non-strict types:
/// `{"dynamicValidation": {"context": "refs"}, "type": ["string"]}`, in that order (the enum error prints first:
/// 09/12 order check, lot 207 lo/000195). `None` when a module pattern does not compile.
fn ref_value<'t>(t: &Targets, entry: &'t (Node, Node), node: &Node) -> Option<Vec<VError<'t>>> {
    let value = py(node);
    let mut out = Vec::new();
    let refs = refs_of(t);
    if !refs.iter().any(|r| equal(&Py::Str((*r).into()), &value)) {
        match &value {
            Py::Str(name) => {
                if let Some((message, context)) = refs_any_of(t, name, &refs)? {
                    let mut e = error(Some(entry), message);
                    e.context = context;
                    out.push(e);
                }
            }
            // an integer meets the patterns of module names as its text (Linux lot 3023 lo/000357: `Ref: 0` in SAM)
            Py::Int(i) if !t.modules.is_empty() => {
                if let Some((message, context)) = refs_any_of_shown(t, &i.to_string(), &i.to_string(), &refs)? {
                    let mut e = error(Some(entry), message);
                    e.context = context;
                    out.push(e);
                }
            }
            // the patterns of module names would meet another value that is not a `str`: left silent
            _ if !t.modules.is_empty() => {}
            _ => {
                let list: Vec<String> = refs.iter().map(|r| py_repr(r)).collect();
                out.push(error(Some(entry), format!("{} is not one of [{}]", value.repr(), list.join(", "))));
            }
        }
    }
    if node.is_map() || node.is_seq() {
        out.push(error(Some(entry), format!("{} is not of type 'string'", value.repr())));
    }
    Some(out)
}

/// `{"Ref": {"Fn::If": ...}}` where `Fn::If` is allowed: `FunctionFilter` runs `fn_if` on the root of `ref.json` (only
/// its structure, `other/functions/if.json`, can fail there) and hands the condition scenarios of the value to the
/// `if`/`else` of `ref.json`. A well-formed `Fn::If` yields its two values (a value that is an object is left silent, as
/// is any `Fn::If` inside another one, whose scenarios may drop a value); a broken one yields itself.
fn ref_if<'t>(t: &Targets, entry: &'t (Node, Node), ctx: &Ctx<'t>) -> Option<Vec<VError<'t>>> {
    let conditions = crate::rules_resources::conditions()?;
    let f = entry.1.entries().first()?;
    let items = match &f.1.kind {
        crate::load::Kind::Seq(items) => Some(items),
        _ => None,
    };
    let known = |n: &Node| matches!(py(n), Py::Str(s) if conditions.iter().any(|c| *c == *s));
    if let Some(items) = items.filter(|i| i.len() == 3 && known(&i[0])) {
        if ctx.cfn_path.iter().any(|p| &**p == "Fn::If") {
            return None;
        }
        let mut out: Vec<VError<'t>> = Vec::new();
        for (i, item) in items.iter().enumerate().skip(1) {
            // a branch the conditions pinned here rule out is not one of the scenarios; `If.fn_if` says so (W1028)
            if let Some(name) = items[0].as_str()
                && let Some(mut e) = crate::rules_fnval::if_unreachable(name, i, f, ctx)
            {
                e.path.push_front(Seg::Key(entry));
                out.push(e);
                continue;
            }
            if item.is_map() {
                continue;
            }
            for e in ref_value(t, entry, item)? {
                if !out.iter().any(|o| o.message == e.message) {
                    out.push(e);
                }
            }
        }
        return Some(out);
    }
    let mut out = ref_value(t, entry, &entry.1)?;
    let at = |path: &[Seg<'t>], message: String| {
        let mut e = error(Some(entry), message);
        e.path.extend(path.iter().cloned());
        e
    };
    let Some(items) = items else {
        out.push(at(&[Seg::Key(f)], format!("{} is not of type 'array'", py(&f.1).repr())));
        return Some(out);
    };
    // inside `Fn::FindInMap` (mutant 002807) and `Fn::GetAtt` cfn-lint 1.61.0 leaves the condition name unchecked; inside
    // these it checks it (Linux lot 3023 lo/000491, lo/005435; probe rf2.yaml); any other function: left silent
    let checked = ["Fn::If", "Fn::Join", "Fn::Select", "Fn::Sub", "Fn::Base64", "Fn::Split", "Fn::Cidr", "Fn::GetAZs", "Fn::ImportValue"];
    let nested = ctx.path.iter().any(|p| matches!(p, Seg::Key(e) if e.0.as_str().is_some_and(|k| k.starts_with("Fn::") && !checked.contains(&k))));
    if items.len() < 3 {
        out.push(at(&[Seg::Key(f)], format!("expected minimum item count: 3, found: {}", items.len())));
    } else if items.len() > 3 {
        out.push(at(&[Seg::Key(f)], format!("expected maximum item count: 3, found: {}", items.len())));
    }
    if let Some(first) = items.first().filter(|n| !nested && !n.is_map() && !n.is_seq() && !matches!(py(n), Py::None) && !known(n)) {
        let list: Vec<String> = conditions.iter().map(|c| py_repr(c)).collect();
        out.push(at(&[Seg::Key(f), Seg::Index(0)], format!("{} is not one of [{}]", py(first).repr(), list.join(", "))));
    }
    Some(out)
}

fn refs_of(t: &Targets) -> Vec<&str> {
    t.parameters.iter().map(|(n, _)| n.as_str()).chain(t.resources.iter().map(String::as_str)).chain(PSEUDO_SORTED).collect()
}

/// `Ref.ref` past the name check: a parameter, pseudo parameter or resource whose value cannot have one of `types`.
fn ref_wrong_type(t: &Targets, name: &str, types: &[String]) -> bool {
    let no_scalar = types.iter().all(|t| !["string", "boolean", "integer", "number"].contains(&t.as_str()));
    let no_array = types.iter().all(|t| t != "array");
    if let Some((_, ptype)) = t.parameters.iter().find(|(n, _)| n == name) {
        (no_scalar && !list_type(ptype)) || (!no_scalar && no_array && !single_type(ptype))
    } else if PSEUDO_SINGLE.contains(&name) || name == "AWS::NotificationARNs" {
        let is_list = name == "AWS::NotificationARNs";
        (no_scalar && !is_list) || (!no_scalar && no_array && is_list)
    } else {
        t.resources.iter().any(|r| r == name) && no_scalar
    }
}

/// Python's `str.isspace` (what `\s` matches in a `str` pattern).
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `REGEX_SUB_PARAMETERS.findall` (`\${\s*([^!\s].*?)\s*}`), each name stripped as `Sub._validate_string` does.
fn sub_parameters(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut i) = (Vec::new(), 0);
    while i + 1 < c.len() {
        if c[i] != '$' || c[i + 1] != '{' {
            i += 1;
            continue;
        }
        let mut start = i + 2;
        while start < c.len() && py_space(c[start]) {
            start += 1;
        }
        let mut found = None;
        if start < c.len() && c[start] != '!' {
            let mut k = start + 1;
            while k <= c.len() {
                let mut j = k;
                while j < c.len() && py_space(c[j]) {
                    j += 1;
                }
                if j < c.len() && c[j] == '}' {
                    found = Some((k, j));
                    break;
                }
                if k == c.len() || c[k] == '\n' {
                    break;
                }
                k += 1;
            }
        }
        match found {
            Some((k, j)) => {
                out.push(c[start..k].iter().collect::<String>().trim().to_string());
                i = j + 1;
            }
            None => i += 1,
        }
    }
    out
}

/// `Sub._validate_string`: each `${name}` that is not a key of the parameter map (a `Ref` to itself does not count)
/// is a `Ref` checked against `{"type": ["string"]}`, reported at `Fn::Sub` with the name for `{'Ref': name}`. A
/// name with a dot that is not a resource is a `Fn::GetAtt` (`sub_getatt`).
fn sub_strings<'t>(t: &Targets, entry: &'t (Node, Node), ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let getatt = ctx.functions.contains(&"Fn::GetAtt");
    let (string, map) = match &entry.1.kind {
        crate::load::Kind::Seq(items) => (items.first(), items.get(1)),
        _ => (Some(&entry.1), None),
    };
    let Some(Py::Str(string)) = string.map(py) else { return Vec::new() };
    let keys: Vec<Py> = map.map(Node::entries).unwrap_or_default().iter().filter(|(k, v)| !matches!(crate::schema::is_function(&Inst::of(v)), Some(("Ref", r)) if equal(&py(r), &py(k)))).map(|(k, _)| py(k)).collect();
    let refs = refs_of(t);
    let mut out = Vec::new();
    for p in sub_parameters(&string) {
        let name = Py::Str(p.clone().into());
        if p.contains('.') && !t.resources.contains(&p) {
            out.extend(sub_getatt(t, &p, entry, getatt));
            continue;
        }
        if keys.iter().any(|k| equal(k, &name)) || dyn_ref(&p) {
            continue;
        }
        let mut context = Vec::new();
        let message = if !refs.iter().any(|r| *r == p) {
            match refs_any_of(t, &p, &refs) {
                None => return Vec::new(),
                Some(None) => continue,
                Some(Some((m, c))) => {
                    context = c;
                    m
                }
            }
        } else if ref_wrong_type(t, &p, &[String::from("string")]) {
            format!("{} is not of type 'string'", py_repr(&p))
        } else {
            out.extend(no_echo(t, &p, ctx, plain_key("Fn::Sub")).map(|e| VError { keyword: Some("fn_sub".into()), ..e }));
            continue;
        };
        let mut e = VError::new(message);
        // `Sub` builds these paths from the literal "Fn::Sub" (a plain `str`, no marks): the position comes from
        // looking the path up in the template, which falls back to an outer key when the path left a resolved
        // `Fn::If` out (an `UpdatePolicy` that is an `Fn::If`: pc-208 lo/016747)
        e.path.push_back(Seg::Key(plain_key("Fn::Sub")));
        e.keyword = Some("fn_sub".into());
        e.rule = Some("E1019");
        e.context = context;
        out.push(e);
    }
    out
}

/// The key "Fn::Sub" or "Ref" as a plain Python `str` (no position of its own; see `key_position`).
pub fn plain_key(name: &str) -> &'static (Node, Node) {
    static K: std::sync::OnceLock<[(Node, Node); 2]> = std::sync::OnceLock::new();
    let keys = K.get_or_init(|| {
        let at = crate::load::Pos { line: 0, col: 0 };
        let node = |text: &str| Node { kind: crate::load::Kind::Scalar { value: text.into(), plain: false }, start: at, end: at };
        ["Fn::Sub", "Ref"].map(|k| (node(k), node("")))
    });
    &keys[usize::from(name == "Ref")]
}

/// `Fn::Equals` items in `Conditions` (`conditions/Configuration.py` evolves the context with `resources={}`, non-strict
/// types; `equals.json` gives each item `cfnContext` functions and `{"type": ["string"]}`): the errors of the item's own
/// function that keep the `ref` keyword (E1020), as findings under `path` (whose last index is the item's place in the
/// list as written: cfn-lint sorts the list in place, so positions follow the item).
pub fn equals_item<'t>(template: &'t Node, item: &'t Node, path: &[Seg<'t>], rules: bool, owner: &'static str, out: &mut Vec<crate::rules::Finding>) {
    static S: std::sync::OnceLock<Json> = std::sync::OnceLock::new();
    let Some(saved) = TARGETS.with(|t| t.borrow().clone()) else { return };
    if crate::schema::is_function(&Inst::of(item)).is_none() {
        return;
    }
    let schema = S.get_or_init(|| parse_json(r#"{"type": ["string"]}"#).expect("schema"));
    if !rules {
        TARGETS.with(|t| *t.borrow_mut() = Some(std::rc::Rc::new(Targets { resources: Vec::new(), modules: Vec::new(), ..(*saved).clone() })));
    }
    let ctx = Ctx {
        path: path.to_vec(),
        cfn_path: vec!["Conditions".into(), "*".into(), "Fn::Equals".into(), "*".into()],
        functions: vec!["Ref", "Fn::FindInMap", "Fn::Sub", "Fn::Join", "Fn::Select", "Fn::Split", "Fn::Length", "Fn::ToJsonString"],
        strict_types: false,
        unresolvable: false,
        add_cfn_lint_keyword: false,
        validate_dynamic_references: true,
        swaps: 0,
        assumed: None,
    };
    let errs = Validator::new(schema, &crate::rules_schema::Registry).iter_errors(Inst::of(item), schema, &ctx);
    TARGETS.with(|t| *t.borrow_mut() = Some(saved));
    // `Equals.fix_errors` renames every error to `fn_equals` (E8003) but those of `ref`
    // and E1030/E1031, which name their own error (tests/ngach64/lang.yaml lines 2, 3)
    for e in &errs {
        let own = e.keyword.as_deref() == Some("ref") || matches!(e.rule, Some("E1030" | "E1031"));
        // `Equals.fix_errors` (`Conditions`): what a nested function reports under its own rule becomes `fn_equals`
        // (E8003), and the outermost of `Fn::And`/`Fn::Not`/`Fn::Or` renames it again (`owner`), same message (lot 207
        // lo/000739: `expected minimum item count` of a `Fn::FindInMap` inside one; lot 206 lo/000438 under `Fn::And`)
        if !own {
            // (in `Rules` too: Linux lot 3027 lo/005176, probe rq2.json)
            if e.rule.is_some_and(|r| FUNCTION_RULES.iter().any(|(_, f)| *f == r)) {
                crate::rules_schema::convert_as(e, path, template, owner, out);
            }
            continue;
        }
        // in `Rules` the errors under it (the `anyOf` of module names) take the id of the rule that walks there
        // (`RuleCondition` E1702, `Assert` E1701): neither rule set names `enum` or `pattern`
        let mut e = e.clone();
        if rules {
            let own = if path.iter().any(|s| s.is("RuleCondition")) { "E1702" } else { "E1701" };
            for c in &mut e.context {
                c.rule.get_or_insert(own);
            }
        }
        crate::rules_schema::convert(&e, path, template, &None, out);
    }
}

/// `cfnlint.helpers.FUNCTIONS`, what the rules below widen the context to.
const FUNCTIONS: [&str; 18] = [
    "Fn::Base64", "Fn::Cidr", "Fn::Contains", "Fn::FindInMap", "Fn::ForEach::[a-zA-Z0-9]+", "Fn::GetAtt", "Fn::GetAZs", "Fn::GetStackOutput", "Fn::If", "Fn::ImportValue", "Fn::Join", "Fn::Length", "Fn::Select",
    "Fn::Split", "Fn::Sub", "Fn::ToJsonString", "Fn::Transform", "Ref",
];

/// `CreationPolicy._get_schema`.
fn creation_policy_schema(resource_type: &str) -> &'static str {
    match resource_type {
        "AWS::AppStream::Fleet" => r#"{"type": "object", "additionalProperties": false, "properties": {"StartFleet": {"type": "boolean"}}}"#,
        "AWS::AutoScaling::AutoScalingGroup" => r#"{"type": "object", "additionalProperties": false, "properties": {"AutoScalingCreationPolicy": {"type": "object", "additionalProperties": false, "properties": {"MinSuccessfulInstancesPercent": {"type": "integer"}}}, "ResourceSignal": {"additionalProperties": false, "type": "object", "properties": {"Timeout": {"type": "string"}, "Count": {"type": "integer"}}}}}"#,
        "AWS::CloudFormation::WaitCondition" => r#"{"type": "object", "additionalProperties": false, "properties": {"ResourceSignal": {"additionalProperties": false, "type": "object", "properties": {"Timeout": {"type": "string"}, "Count": {"type": "integer"}}}}}"#,
        _ => "{}",
    }
}

/// The function errors of the `cfnLint` rules that widen the context to every function before their own schema:
/// E3028 (`Resources/*/Metadata`, `other/resources/metadata.json`), E3055 (`Resources/*/CreationPolicy`) and E3016
/// (`Resources/*`, `update_policy.json`), E3009 (`AWS::CloudFormation::Init`, `cfn_init.json`).
/// Their own
/// schema errors are not ported (left silent); only the errors a function keyword names after itself come out.
/// Whether the function checks run here (not in module, SAM or language-extensions templates): src/rules_fnval.rs.
/// Run `f` as under a context with `resources={}` (E6102, `Outputs/*/Export/Name`): only parameters and pseudo parameters
/// can be named there.
pub fn without_resources<R>(f: impl FnOnce() -> R) -> R {
    let Some(saved) = TARGETS.with(|t| t.borrow().clone()) else { return f() };
    TARGETS.with(|t| *t.borrow_mut() = Some(std::rc::Rc::new(Targets { resources: Vec::new(), modules: Vec::new(), types: Vec::new(), sg_vpc: Vec::new(), ..(*saved).clone() })));
    let r = f();
    TARGETS.with(|t| *t.borrow_mut() = Some(saved));
    r
}

pub fn targets_known() -> bool {
    TARGETS.with(|t| t.borrow().is_some())
}

/// `context.resources` in its order: the typed resources, then the ones SAM would generate (`None`: not read).
pub fn context_resources() -> Option<Vec<String>> {
    TARGETS.with(|t| t.borrow().as_ref().map(|t| t.resources.clone()))
}

/// One parse per embedded schema text, not one per resource (these few texts are `'static`: keyed by address and length).
fn parsed_once(text: &'static str) -> &'static Json {
    thread_local! {
        static PARSED: RefCell<Vec<((usize, usize), &'static Json)>> = const { RefCell::new(Vec::new()) };
    }
    PARSED.with(|p| {
        let key = (text.as_ptr() as usize, text.len());
        if let Some((_, j)) = p.borrow().iter().find(|(k, _)| *k == key) {
            return *j;
        }
        let j: &'static Json = Box::leak(Box::new(parse_json(text).expect("schema")));
        p.borrow_mut().push((key, j));
        j
    })
}

pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if TARGETS.with(|t| t.borrow().is_none()) {
        return Vec::new();
    }
    // (E1051 too: a secrets manager reference in `Metadata`, Linux lot 3030 lo/001608)
    // (W1030 too: a `Ref` resolved inside `AWS::CloudFormation::Init`, pc-205 lo/001200 `config: {Ref: AWS::Region}`)
    let only_fn = |errs: Vec<VError<'t>>| -> Vec<VError<'t>> {
        errs.into_iter()
            .filter(|e| e.rule.is_some_and(|r| reported(r) || (r == "E1051" && crate::rules_res2::reported(r)) || (matches!(r, "W1030" | "W1020" | "W1019" | "W2010") && crate::rules_fnval::reported(r))))
            .collect()
    };
    let text = match keyword {
        // `Outputs/*` (E6101, `outputs/Value.py`) is not here: cfn-lint names the function errors of an output
        // `Value` E6101 (tests/fn21/ctx1.out, lines 38 and 42)
        // `Outputs/*/Export/Name` (E6102, Ref without resources): the keyword is not reached by this engine yet;
        // left silent (tests/fn21/ctx1.out line 40)
        "Resources/*/Metadata" => r#"{"additionalProperties": {"type": ["object", "array", "string", "integer", "number", "boolean"]}, "properties": {"AWS::CloudFormation::Init": {"additionalProperties": true, "properties": {}, "type": "object"}}, "type": ["object", "array"]}"#,
        "Resources/*/CreationPolicy" => {
            let Some(Seg::Key((name, _))) = ctx.path.get(1) else { return Vec::new() };
            let Py::Str(name) = py(name) else { return Vec::new() };
            // `context.resources[resource_name].type` first: a resource without a string `Type` is not there, the
            // `KeyError` ends the `cfnLint` keyword (one error of it, under the resource's rule)
            let ty = TARGETS.with(|t| t.borrow().as_ref().and_then(|t| t.types.iter().find(|(r, _)| *r == name).map(|(_, ty)| ty.clone())));
            let Some(ty) = ty else {
                let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", py_repr(&py_repr(&name))));
                e.keyword = Some("cfnLint".into());
                return vec![e];
            };
            // `Fn::Select` there is E3055's own error, and the check stops
            if matches!(crate::schema::is_function(&inst), Some(("Fn::Select", _))) {
                return Vec::new();
            }
            creation_policy_schema(&ty)
        }
        // E3016 (`updatepolicy/Configuration.py`) on the whole resource
        "Resources/*" => {
            let Some(policy) = inst.node.is_map().then(|| inst.node.get("UpdatePolicy")) else { return Vec::new() };
            if policy.is_some_and(|p| matches!(crate::schema::is_function(&Inst::of(p)), Some(("Fn::Select", _)))) {
                return Vec::new();
            }
            include_str!("../data/schemas/other/resources/update_policy.json")
        }
        _ => return Vec::new(),
    };
    let schema = parsed_once(text);
    let c = Ctx { functions: FUNCTIONS.to_vec(), strict_types: false, add_cfn_lint_keyword: false, ..ctx.clone() };
    let mut errs = Validator::new(schema, &crate::rules_schema::Registry).iter_errors(inst, schema, &c);
    // the errors under a function error (the `anyOf` of module names) take the id of the `cfnLint` rule itself
    let own = match keyword {
        "Resources/*/Metadata" => "E3028",
        "Resources/*/CreationPolicy" => "E3055",
        _ => "E3016",
    };
    for e in &mut errs {
        for c in &mut e.context {
            c.rule.get_or_insert(own);
        }
    }
    let before = errs.len();
    // E3009 (`CfnInit.py`), which E3028's property validators reach through the `cfnLint` keyword. An `Init` that is
    // itself a function (one key of `FUNCTIONS`) is handed by the function filter to that function's keyword alone: the
    // `cfnLint` keyword never runs (pc-211 lo/007789 `Init: {Ref: AWS::Region}`, no W1030); an `Fn::If` still checks
    // its branches against the schema
    let is_fn = |n: &Node| n.is_map() && n.entries().len() == 1 && n.entries()[0].0.as_str().is_some_and(|k| k != "Fn::If" && FUNCTIONS.contains(&k));
    if keyword == "Resources/*/Metadata"
        && let Some(entry) = inst.node.is_map().then(|| inst.node.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == "AWS::CloudFormation::Init"))).flatten()
        && !is_fn(&entry.1)
    {
        static INIT: std::sync::OnceLock<Json> = std::sync::OnceLock::new();
        let init = INIT.get_or_init(|| parse_json(include_str!("../data/schemas/other/resources/cfn_init.json")).expect("embedded schema"));
        errs.extend(Validator::new(init, &crate::rules_schema::Registry).descend(Inst::of(&entry.1), init, &c, Some(Seg::Key(entry)), None, Some("AWS::CloudFormation::Init")));
    }
    // E3009's own id for them is not checked: the errors under its function errors are left out
    for e in errs.iter_mut().skip(before) {
        e.context.clear();
    }
    if keyword == "Resources/*/Metadata" {
        // `_clean_error`: an error no keyword named takes the id of the rule that raised it
        for (i, e) in errs.iter_mut().enumerate() {
            e.rule.get_or_insert(if i < before { "E3028" } else { "E3009" });
        }
    }
    only_fn(errs)
}

/// E1030 `Length.fn_length`, E1031 `ToJsonString.fn_tojsonstring` without the language extensions: the function
/// fails at once, before any other check (even in composite validation).
pub fn transform_error<'t>(name: &str) -> Option<VError<'t>> {
    let rule = match name {
        "Fn::Length" => "E1030",
        "Fn::ToJsonString" => "E1031",
        _ => return None,
    };
    (!lang_ext()).then(|| VError { rule: Some(rule), ..VError::new(format!("{name} is not supported without 'AWS::LanguageExtensions' transform")) })
}

/// `{"Ref": <function>}`.
pub fn holds_function(inst: Inst) -> bool {
    inst.node.entries().first().is_some_and(|e| crate::schema::is_function(&Inst::of(&e.1)).is_some())
}

fn has_novalue(n: &Node) -> bool {
    crate::schema::is_novalue(n) || n.items().iter().any(has_novalue) || n.entries().iter().any(|e| has_novalue(&e.1))
}

/// `Ref.ref` → `BaseFn.validate` on a value that is itself a function: `FunctionFilter` runs that function on the
/// root of `ref.json` (no `type`, so no output-type check) before its `cfnContext` could narrow the functions, and
/// `Ref.fix_errors` names every error `ref` (E1020). Only the functions whose own check is ported are followed, and
/// only when they are allowed where the `Ref` stands; their `resolve` (it runs when they have no error) is not.
pub fn ref_fn<'t>(hooks: &dyn Hooks, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: std::sync::OnceLock<Json> = std::sync::OnceLock::new();
    const FOLLOWED: [&str; 11] = ["Fn::Base64", "Fn::Cidr", "Fn::FindInMap", "Fn::GetAZs", "Fn::GetAtt", "Fn::ImportValue", "Fn::Join", "Fn::Select", "Fn::Split", "Fn::Sub", "Ref"];
    if TARGETS.with(|t| t.borrow().is_none()) {
        return Vec::new();
    }
    let Some(entry) = inst.node.entries().first() else { return Vec::new() };
    let Some((name, _)) = crate::schema::is_function(&Inst::of(&entry.1)) else { return Vec::new() };
    // `{"Ref": {"Ref": null}}`: cfn-lint drops the null, so the outer `Ref` holds `{}`, a plain object to `ref.json`
    // (both its errors, on the outer key; with or without the language extensions: tests/ref_in_ref)
    if name == "Ref" && entry.1.entries().first().is_some_and(|e| matches!(py(&e.1), Py::None)) {
        let t = TARGETS.with(|t| t.borrow().clone());
        let Some(t) = t else { return Vec::new() };
        let mut out = Vec::new();
        // as in `ref_value`: the patterns of module names meet no object, so only the type error is left there
        if t.modules.is_empty() {
            let list: Vec<String> = refs_of(&t).iter().map(|r| py_repr(r)).collect();
            out.push(error(Some(entry), format!("{{}} is not one of [{}]", list.join(", "))));
        }
        out.push(error(Some(entry), "{} is not of type 'string'".to_string()));
        return out;
    }
    // with the language extensions a function inside `Ref` has its own, wider schema (`then` of ref.json, which the
    // validator picks by its `transformCheck`): only a nested `Ref` is followed there, whose check is the same
    if lang_ext() && name != "Ref" {
        return Vec::new();
    }
    // a function not allowed where the `Ref` stands is a plain object to `ref.json`; `Fn::If` yields its scenarios
    // (`Fn::ToJsonString`, `Fn::Length`: their own rule only asks for the transform; tests/fn39/a.yaml)
    if !ctx.functions.contains(&name) || ["Fn::If", "Fn::ToJsonString", "Fn::Length"].contains(&name) {
        let t = TARGETS.with(|t| t.borrow().clone());
        let Some(t) = t else { return Vec::new() };
        // in `Conditions` no `Fn::If` is allowed and the context knows no condition to split on: a plain object
        let split = name == "Fn::If" && !ctx.path.first().is_some_and(|p| p.is("Conditions"));
        // shortcut: cfn-lint prints that object without its `AWS::NoValue` parts; silent until the text is rebuilt so
        if name == "Fn::If" && !split && has_novalue(&entry.1) {
            return Vec::new();
        }
        let mut out = if split { ref_if(&t, entry, ctx) } else { ref_value(&t, entry, &entry.1) }.unwrap_or_default();
        // `BaseFn.validate` runs the function itself first: its rule asks for the transform (E1030, E1031 keep their id)
        // (inside another function's arguments it is a plain object: its rule never runs)
        out.extend(transform_error(name).filter(|_| ctx.functions.contains(&name)).map(|mut e| {
            e.path.push_front(Seg::Key(entry));
            e
        }));
        return out;
    }
    if !FOLLOWED.contains(&name) || !ctx.functions.contains(&name) {
        return Vec::new();
    }
    let schema = S.get_or_init(|| parse_json(include_str!("../data/schemas/other/functions/ref.json")).expect("embedded schema"));
    let c = Ctx { strict_types: false, add_cfn_lint_keyword: false, ..ctx.clone() };
    let mut out = Validator::new(schema, hooks).descend(Inst::of(&entry.1), schema, &c, Some(Seg::Key(entry)), None, None);
    for e in &mut out {
        if e.keyword.as_deref() != Some("ref") {
            e.keyword = Some("ref".into());
            // `fix_errors` only renames the validator: W6001 and W1020 (`rule=self`) keep their id
            if !e.rule.is_some_and(stamped) {
                e.rule = Some("E1020");
            }
            e.context.clear();
        }
    }
    out
}

/// Every function name a `cfnContext` can list, as the `&'static str` that [`Ctx::functions`] holds.
const FUNCTION_NAMES: [&str; 23] = [
    "Condition", "Fn::And", "Fn::Base64", "Fn::Cidr", "Fn::Contains", "Fn::Equals", "Fn::FindInMap", "Fn::ForEach::[a-zA-Z0-9]+", "Fn::GetAZs", "Fn::GetAtt", "Fn::GetStackOutput", "Fn::If", "Fn::ImportValue",
    "Fn::Join", "Fn::Length", "Fn::Not", "Fn::Or", "Fn::Select", "Fn::Split", "Fn::Sub", "Fn::ToJsonString", "Fn::Transform", "Ref",
];

pub fn function_name(name: &str) -> Option<&'static str> {
    FUNCTION_NAMES.iter().find(|f| **f == name).copied()
}

thread_local! {
    /// `context.transforms.transforms`: the template's `Transform` names.
    static TRANSFORMS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn lang_ext() -> bool {
    TRANSFORMS.with(|x| x.borrow().iter().any(|n| n == "AWS::LanguageExtensions"))
}

/// `dynamicValidation`: `transformCheck` fails when the template lacks that transform; `context` (an enum of the
/// template's refs, conditions or mappings) is not ported and answers "unknown".
pub fn dynamic_validation<'t>(v: &Validator, dv: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if !matches!(dv, Json::Obj(_)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(t) = dv.get("transformCheck").and_then(Json::as_str)
        && !TRANSFORMS.with(|x| x.borrow().iter().any(|n| n == t))
    {
        out.push(VError::new(format!("Transform {} is required but not present in the template", py_repr(t))));
    }
    // `context: conditions`: an enum of the template's condition names, in template order (`Fn::If`, E1028)
    if dv.get("context").and_then(Json::as_str) == Some("conditions")
        && dv.get("pathCheck").is_none()
        // a `Conditions` that is not a mapping leaves cfn-lint's context with none (`create_context_for_template`)
        && let Some(names) = v.hooks.conditions().or_else(|| crate::rules_resources::conditions().is_none().then(Vec::new))
    {
        let s = Json::Obj(vec![("enum".into(), Json::Arr(names.into_iter().map(Json::Str).collect()))]);
        out.extend(v.descend(inst, &s, ctx, None, None, None));
        return out;
    }
    if dv.get("context").is_some() || dv.get("pathCheck").is_some() {
        let mut e = VError::new(String::from("dynamicValidation context is not ported"));
        e.unknown = true;
        out.push(e);
    }
    out
}

/// The rule of each function keyword [`base_fn`] runs (cfn-lint's `E1001` rule set).
const FUNCTION_RULES: [(&str, &str); 13] = [("fn_tojsonstring", "E1031"), ("fn_if", "E1028"), ("fn_getstackoutput", "E1033"), ("fn_getatt", "E1010"), ("fn_sub", "E1019"), ("fn_getazs", "E1015"), ("fn_base64", "E1021"), ("fn_cidr", "E1024"), ("fn_findinmap", "E1011"), ("fn_importvalue", "E1016"), ("fn_join", "E1022"), ("fn_select", "E1017"), ("fn_split", "E1018")];

/// `other/functions/<name>.json`, for the functions [`base_fn`] runs.
fn function_schema(keyword: &str) -> Option<&'static Json> {
    static S: std::sync::OnceLock<Vec<(&str, Json)>> = std::sync::OnceLock::new();
    let all = S.get_or_init(|| {
        [
            ("fn_base64", include_str!("../data/schemas/other/functions/base64.json")),
            ("fn_cidr", include_str!("../data/schemas/other/functions/cidr.json")),
            ("fn_findinmap", include_str!("../data/schemas/other/functions/findinmap.json")),
            ("fn_getazs", include_str!("../data/schemas/other/functions/getazs.json")),
            ("fn_getatt", include_str!("../data/schemas/other/functions/getatt.json")),
            ("fn_sub", include_str!("../data/schemas/other/functions/sub.json")),
            ("fn_tojsonstring", include_str!("../data/schemas/other/functions/tojsonstring.json")),
            ("fn_importvalue", include_str!("../data/schemas/other/functions/importvalue.json")),
            ("fn_join", include_str!("../data/schemas/other/functions/join.json")),
            ("fn_select", include_str!("../data/schemas/other/functions/select.json")),
            ("fn_split", include_str!("../data/schemas/other/functions/split.json")),
            ("fn_if", include_str!("../data/schemas/other/functions/if.json")),
            ("fn_getstackoutput", include_str!("../data/schemas/other/functions/getstackoutput.json")),
        ]
        .into_iter()
        .map(|(k, t)| (k, parse_json(t).expect("embedded schema")))
        .collect()
    });
    all.iter().find(|(k, _)| *k == keyword).map(|(_, s)| s)
}

fn obj_mut<'a>(j: &'a mut Json, key: &str) -> Option<&'a mut Json> {
    match j {
        Json::Obj(e) => e.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// `Select.schema`: with a list to select from, the index of both branches gets `maximum: len(list) - 1`.
fn select_schema(base: &Json, value: &Node) -> Option<Json> {
    let items = value.is_seq().then(|| value.items()).filter(|i| i.len() == 2)?;
    if !items[1].is_seq() {
        return None;
    }
    let maximum = items[1].items().len() as i64 - 1;
    let mut s = base.clone();
    for branch in ["then", "else"] {
        let index = obj_mut(&mut s, "cfnContext").and_then(|c| obj_mut(c, "schema")).and_then(|c| obj_mut(c, branch)).and_then(|c| obj_mut(c, "prefixItems"));
        let Some(Json::Arr(prefix)) = index else { return None };
        let inner = prefix.first_mut().and_then(|c| obj_mut(c, "cfnContext")).and_then(|c| obj_mut(c, "schema"));
        let Some(Json::Obj(e)) = inner else { return None };
        e.retain(|(k, _)| k != "maximum");
        e.push(("maximum".into(), Json::Int(maximum)));
    }
    Some(s)
}

/// `_translate_types`: what a function's own type can stand for when types are not strict.
fn compatible(t: &str) -> &'static [&'static str] {
    match t {
        "string" => &["string", "number", "boolean", "integer"],
        "integer" => &["integer", "number", "string"],
        "boolean" => &["boolean", "string"],
        "number" => &["number", "string"],
        "array" => &["array"],
        "object" => &["object"],
        _ => &[],
    }
}

/// Whether cfn-lint itself puts this rule on the error (`rule=self`, `err.rule = ...`): a parent that renames the
/// validator or fills in a missing rule leaves it. The other ids on function errors (E1010, E1019, E1022...) are put
/// there ahead of time by this engine, and are the parent's to replace.
pub fn stamped(rule: &str) -> bool {
    !rule.starts_with('E') || matches!(rule, "E1027" | "E1030" | "E1031" | "E1040" | "E1041" | "E1050" | "E1051" | "E1052" | "E8007")
}

/// `BaseFn.validate` past its output-type check (that check and `resolve`, W1030 and kin, only report under the
/// function's own rule): the value against the function's schema, non-strict types, no `cfnLint` keyword, and
/// `fix_errors` naming every error after the function except those of `ref`. The renamed errors keep no children:
/// the function rules are not reported yet, so only E1020 errors of a nested `Ref` come out.
pub fn base_fn<'t>(hooks: &dyn Hooks, keyword: &str, types: &[String], inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    // Module, SAM and language-extensions templates: left silent, as for `Ref`
    if TARGETS.with(|t| t.borrow().is_none()) {
        return Vec::new();
    }
    let (Some(base), Some(entry)) = (function_schema(keyword), inst.node.entries().first()) else { return Vec::new() };
    if entry.1.start == crate::load::Pos::default() || inst.node.start == crate::load::Pos::default() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // `validate_fn_output_types`: `is_types_compatible(self.types, tS)`, never strict
    let own: &[&str] = match keyword {
        "fn_base64" | "fn_join" | "fn_sub" | "fn_tojsonstring" => &["string"],
        "fn_cidr" | "fn_split" | "fn_getazs" => &["array"],
        "fn_findinmap" => &["array", "boolean", "integer", "number", "string"],
        "fn_importvalue" | "fn_getstackoutput" => &["boolean", "integer", "number", "string"],
        _ => &["array", "boolean", "integer", "number", "object", "string"],
    };
    if !types.is_empty() && !types.iter().any(|t| own.iter().any(|o| compatible(o).contains(&t.as_str()))) {
        let reprs: Vec<String> = types.iter().map(|t| py_repr(t)).collect();
        out.push(VError::new(format!("{} is not of type {}", inst.py().repr(), reprs.join(", "))));
    }
    let tweaked = if keyword == "fn_select" { select_schema(base, &entry.1) } else { None };
    let schema = tweaked.as_ref().unwrap_or(base);
    let c = Ctx { strict_types: false, add_cfn_lint_keyword: false, ..ctx.clone() };
    out.extend(Validator::new(schema, hooks).descend(Inst::of(&entry.1), schema, &c, Some(Seg::Key(entry)), None, None));
    for e in &mut out {
        if e.keyword.as_deref() != Some("ref") {
            e.keyword = Some(keyword.into());
            // the outer function keeps E1031 (lo/008053), E1050 and its children (pc-207 lo/003980), W1020 of a `Fn::Sub`...
            if !e.rule.is_some_and(stamped) {
                e.rule = FUNCTION_RULES.iter().find(|(k, _)| *k == keyword).map(|(_, r)| *r);
            }
        }
    }
    // `SubNotJoin.validate` (child I1022 of `Fn::Join`, run even past errors) reads `value[0]`/`value[1]` unguarded;
    // the exception becomes one error of `fn_join`
    if let Some(m) = (keyword == "fn_join" && !CDK.with(|c| c.get())).then(|| join_raise(&entry.1)).flatten() {
        let mut e = VError::new(format!("Exception {} raised while validating 'fn_join'", py_repr(&m)));
        e.keyword = Some(keyword.into());
        e.rule = Some("E1022");
        out.push(e);
    }
    if keyword == "fn_findinmap" && out.is_empty() {
        out = find_in_map(entry);
        for e in &mut out {
            e.keyword = Some(keyword.into());
            e.rule = Some("E1011");
        }
    }
    // `Sub.fn_sub` past a clean schema and resolution: `value[1].copy()` then `value[1].items()` on a variable map that
    // is not a mapping (null, or a dynamic reference the filter let through) raises; one error of `fn_sub`
    if let Some(map) = entry.1.items().get(1).filter(|m| keyword == "fn_sub" && out.is_empty() && entry.1.items().len() == 2 && !m.is_map()) {
        let what = if map.is_seq() { "items" } else { "copy" };
        let m = format!("'{}' object has no attribute '{what}'", crate::rules_solo::type_name(map));
        let mut e = VError::new(format!("Exception {} raised while validating 'fn_sub'", py_repr(&m)));
        e.keyword = Some(keyword.into());
        e.rule = Some("E1019");
        return vec![e];
    }
    // `_validate_string` runs `regex.findall` on the string: a number, boolean or null that passed the loose `string`
    // type raises (Linux lots 3022–3023: `Fn::Sub: 0`)
    let string = if entry.1.is_seq() { entry.1.items().first() } else { Some(&entry.1) };
    if keyword == "fn_sub" && out.is_empty() && let Some(odd) = string.filter(|s| matches!(py(s), Py::None | Py::Bool(_) | Py::Int(_) | Py::BigInt(_) | Py::Float(_))) {
        let m = format!("a bytes-like object is required, not '{}'", crate::rules_solo::type_name(odd));
        let mut e = VError::new(format!("Exception {} raised while validating 'fn_sub'", py_repr(&m)));
        e.keyword = Some(keyword.into());
        e.rule = Some("E1019");
        return vec![e];
    }
    if keyword == "fn_sub" && out.is_empty() {
        let t = TARGETS.with(|t| t.borrow().clone()).unwrap_or_default();
        out = sub_strings(&t, entry, ctx);
    }
    out
}

/// `If.fn_if` when the structure (`other/functions/if.json`) fails: those errors alone, under E1028. A check that
/// answers nothing (module, SAM or language-extensions templates) stays "unknown", as before.
pub fn fn_if_structure<'t>(hooks: &dyn Hooks, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let out = base_fn(hooks, "fn_if", &[], inst, ctx);
    if out.is_empty() || out.iter().any(|e| e.unknown) {
        let mut e = VError::new(String::from("Fn::If structure is not valid"));
        e.unknown = true;
        return vec![e];
    }
    out
}

/// `GetAtt._resolve_sam_getatt`: `[a, b]` of strings becomes the longest resource name made of the leading dotted
/// parts (at least two) and the rest. `None` items are values that are not a Python `str`.
fn sam_getatt(t: &Targets, value: Vec<Option<String>>) -> Vec<Option<String>> {
    let (Some(Some(a)), Some(Some(b)), 2) = (value.first(), value.get(1), value.len()) else { return value };
    let joined = format!("{a}.{b}");
    let parts: Vec<&str> = joined.split('.').collect();
    for i in (2..parts.len()).rev() {
        let name = parts[..i].join(".");
        if t.resources.contains(&name) {
            return vec![Some(name), Some(parts[i..].join("."))];
        }
    }
    value
}

/// The first check of `GetAtt._resolve_getatt`: the resource name against the enum of `context.resources` (a name
/// that starts with a module name, other than it, is skipped). The attribute check and the output-type check after
/// it are not ported: left silent.
/// A resource name that is a dynamic reference makes cfn-lint raise (`KeyError`): left silent. The answer's flag is
/// true for an error on the attribute (index 1), false for one on the resource name (index 0).
/// `AWS::CloudFormation::Stack`: cfn-lint's attribute names are the one regex `Outputs..*` (a nested stack's outputs).
fn stack_outputs(ty: &str, default_region: bool) -> bool {
    default_region && ty == "AWS::CloudFormation::Stack"
}

/// `re.fullmatch("Outputs..*", attribute)`: `.` is any character but a line break.
fn stack_output_name(attribute: &str) -> bool {
    attribute.strip_prefix("Outputs").is_some_and(|rest| !rest.is_empty() && !rest.contains('\n'))
}

fn getatt_resource(t: &Targets, value: &[Option<String>]) -> Option<(String, bool)> {
    let Some(Some(name)) = value.first() else { return None };
    if dyn_ref(name) || t.modules.iter().any(|m| name.starts_with(m.as_str()) && name != m) {
        return None;
    }
    let Some((_, ty)) = t.types.iter().rev().find(|(n, _)| n == name) else {
        let list: Vec<String> = t.resources.iter().map(|r| py_repr(r)).collect();
        return Some((format!("{} is not one of [{}]", py_repr(name), list.join(", ")), false));
    };
    let Some(Some(attribute)) = value.get(1) else { return None };
    // a nested stack's outputs (Linux lot 3027 lo/002366: `GetAtt [Stack, ""]`)
    if stack_outputs(ty, t.default_region) {
        if stack_output_name(attribute) {
            return None;
        }
        return Some((format!("{} is not one of ['Outputs..*'] in {}", py_repr(attribute), default_group(t, ty)?), true));
    }
    let attrs = getatt_names(ty, t.default_region)?;
    if attrs.iter().any(|k| fullmatch_dotted(k, attribute)) {
        return None;
    }
    let list: Vec<String> = attrs.iter().map(|k| py_repr(k)).collect();
    Some((format!("{} is not one of [{}] in {}", py_repr(attribute), list.join(", "), default_group(t, ty)?), true))
}

/// The regions `get_resource_schemas_by_regions` groups with us-east-1's schema for the type, printed as cfn-lint
/// prints `regions` in E1010/E6101 ("... in ['us-west-2', 'us-east-1']"). `None` when no region given shares that
/// schema: only us-east-1's schema is followed here, and another group's message would name other regions.
fn default_group(t: &Targets, ty: &str) -> Option<String> {
    let group: Vec<String> = default_regions(t, ty).iter().map(|r| py_repr(r)).collect();
    (!group.is_empty()).then(|| format!("[{}]", group.join(", ")))
}

/// W2030 (nhánh 81): `getatt.json` lets a `Ref` name the resource under `AWS::LanguageExtensions`; `_resolve_getatt`
/// resolves it and descends `{"enum": resources}` with the resolved validator, outside `_clean_resolve_errors`, so in
/// resource properties E3030's `enum` hands a value from `Parameters` to W2030 at the parameter key (`path_override`).
/// Only those names are reported; a value not from a parameter (E1010/E3024) or a valid name (attribute checks) is
/// left silent.
fn getatt_ref_name(t: &Targets, first: &Node, ctx: &Ctx) {
    let in_properties = ctx.path.len() > 2 && ctx.path[0].is("Resources") && ctx.path[2].is("Properties");
    // `Fn::If` and a resource `Condition` make `satisfiable` drop values: left silent
    let conditional = ctx.path.iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref" || k == "Condition")))
        || matches!(&ctx.path[1], Seg::Key((_, item)) if item.get("Condition").is_some());
    if !in_properties || conditional || !crate::rules_fnval::reported("W2030") {
        return;
    }
    let Some((_, Some(p))) = is_function(&Inst::of(first)).map(|(_, v)| ((), v.as_str())) else { return };
    let Some(r) = crate::resolve::parameter_ref(p) else { return };
    let list: Vec<String> = t.resources.iter().map(|r| py_repr(r)).collect();
    for (v, (start, end)) in r.values.into_iter().zip(r.at) {
        let crate::resolve::Val::Str(name) = v else { continue };
        if dyn_ref(&name) || t.resources.contains(&name) || t.modules.iter().any(|m| name.starts_with(m.as_str()) && name != *m) {
            continue;
        }
        let message = format!("{} is not one of [{}] when {} is resolved", py_repr(&name), list.join(", "), py(first).repr());
        crate::rules_fnval::move_finding(crate::rules::Finding { path: crate::resolve::value_path((start, end), Some(&name)), parent: None, rule: "W2030", message, start, end }, first.start);
    }
}

/// `_resolve_getatt` on a `Ref` to a pseudo parameter (`Context.ref_value`: AccountId, StackName, and one value per
/// region for Region, Partition, URLSuffix, StackId, NotificationARNs): a value that is no resource name fails the
/// `enum` with " when {'Ref': ...} is resolved" and stays with the calling rule (E1010, E3024 in Tags, E6101 in
/// Outputs). A value that names a resource (attribute checks follow), `Fn::If` paths and a resource `Condition` that
/// compares the name or `AWS::Region` (`satisfiable` can drop regions), and a list value are left silent.
fn getatt_ref_pseudo(t: &Targets, first: &Node, ctx: &Ctx) -> Vec<String> {
    let Some((_, Some(p))) = is_function(&Inst::of(first)).map(|(_, v)| ((), v.as_str())) else { return Vec::new() };
    if !p.starts_with("AWS::") {
        return Vec::new();
    }
    let in_fn = ctx.path.iter().any(|s| matches!(s, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref" || k == "Condition")));
    // a resource `Condition` passes every value when its Equals compare neither this name nor `AWS::Region` (W1030)
    let condition = match ctx.path.get(1) {
        Some(Seg::Key((_, item))) if ctx.path[0].is("Resources") => item.get("Condition"),
        _ => None,
    };
    let conditional = in_fn
        || condition.is_some_and(|c| !c.as_str().and_then(crate::rules_resources::condition_refs).is_some_and(|refs| !refs.iter().any(|r| r == p || r == "AWS::Region")));
    let Some(r) = (!conditional).then(|| crate::resolve::pseudo_value(p)).flatten() else { return Vec::new() };
    let list: Vec<String> = t.resources.iter().map(|r| py_repr(r)).collect();
    let mut out: Vec<String> = Vec::new();
    for v in r.values {
        let shown = match &v {
            crate::resolve::Val::Str(s) if dyn_ref(s) || t.resources.contains(s) || t.modules.iter().any(|m| s.starts_with(m.as_str()) && s != m) => continue,
            crate::resolve::Val::Str(s) => py_repr(s),
            // NotificationARNs: `getatt.json` wants a string there (E1020 on the `Ref`, not ported)
            crate::resolve::Val::List(_) => continue,
        };
        let m = format!("{shown} is not one of [{}] when {} is resolved", list.join(", "), py(first).repr());
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

/// `_getatts._exceptions`: types whose GetAtt names differ from their `readOnlyProperties`.
const GETATT_EXCEPTIONS: [&str; 40] = [
    "AWS::AppMesh::GatewayRoute", "AWS::AppMesh::Mesh", "AWS::AppMesh::Route", "AWS::AppMesh::VirtualGateway", "AWS::AppMesh::VirtualNode", "AWS::AppMesh::VirtualRouter", "AWS::AppMesh::VirtualService",
    "AWS::AppSync::DataSource", "AWS::Cloud9::EnvironmentEC2", "AWS::CloudWatch::InsightRule", "AWS::DocDB::DBCluster", "AWS::Greengrass::ConnectorDefinition", "AWS::Greengrass::CoreDefinition",
    "AWS::Greengrass::DeviceDefinition", "AWS::Greengrass::FunctionDefinition", "AWS::Greengrass::Group", "AWS::Greengrass::LoggerDefinition", "AWS::Greengrass::ResourceDefinition",
    "AWS::Greengrass::SubscriptionDefinition", "AWS::IoT1Click::Device", "AWS::IoT1Click::Placement", "AWS::IoT1Click::Project", "AWS::Kinesis::StreamConsumer", "AWS::ManagedBlockchain::Member",
    "AWS::MediaConvert::JobTemplate", "AWS::MediaConvert::Preset", "AWS::MediaConvert::Queue", "AWS::MediaLive::Input", "AWS::OpsWorks::Instance", "AWS::OpsWorks::UserProfile",
    "AWS::Route53Resolver::ResolverEndpoint", "AWS::SageMaker::CodeRepository", "AWS::SageMaker::Endpoint", "AWS::SageMaker::EndpointConfig", "AWS::SageMaker::Model", "AWS::SageMaker::NotebookInstance",
    "AWS::SageMaker::NotebookInstanceLifecycleConfig", "AWS::SageMaker::Workteam", "AWS::ServiceDiscovery::Service", "AWS::Transfer::User",
];

/// `_getatts._all_property_types`: every property (walked through objects) is a GetAtt name.
const ALL_PROPERTIES: [&str; 61] = [
    "AWS::Amplify::Branch", "AWS::Amplify::Domain", "AWS::AppSync::DomainName", "AWS::AppSync::FunctionConfiguration", "AWS::AppSync::Resolver",
    "AWS::AutoScaling::AutoScalingGroup", "AWS::Backup::BackupSelection", "AWS::Backup::BackupVault", "AWS::Backup::LogicallyAirGappedBackupVault", "AWS::CodeArtifact::Domain",
    "AWS::CodeArtifact::Repository", "AWS::EC2::CapacityReservation", "AWS::EC2::Instance", "AWS::EC2::SecurityGroup", "AWS::EC2::Subnet", "AWS::EC2::VPC",
    "AWS::EFS::MountTarget", "AWS::EKS::Nodegroup", "AWS::ElastiCache::ReplicationGroup", "AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::Events::EventBus",
    "AWS::EventSchemas::Discoverer", "AWS::EventSchemas::Registry", "AWS::EventSchemas::Schema", "AWS::GameLift::GameSessionQueue", "AWS::GameLift::MatchmakingConfiguration",
    "AWS::GameLift::MatchmakingRuleSet", "AWS::Grafana::Workspace", "AWS::Greengrass::ConnectorDefinition", "AWS::Greengrass::CoreDefinition",
    "AWS::Greengrass::DeviceDefinition", "AWS::Greengrass::FunctionDefinition", "AWS::Greengrass::Group", "AWS::Greengrass::LoggerDefinition",
    "AWS::Greengrass::ResourceDefinition", "AWS::Greengrass::SubscriptionDefinition", "AWS::ImageBuilder::Component", "AWS::ImageBuilder::ContainerRecipe",
    "AWS::ImageBuilder::DistributionConfiguration", "AWS::ImageBuilder::ImagePipeline", "AWS::ImageBuilder::ImageRecipe", "AWS::ImageBuilder::InfrastructureConfiguration",
    "AWS::ManagedBlockchain::Node", "AWS::Neptune::DBCluster", "AWS::RDS::DBInstance", "AWS::RDS::DBParameterGroup", "AWS::RedshiftServerless::Workgroup",
    "AWS::RoboMaker::RobotApplication", "AWS::RoboMaker::SimulationApplication", "AWS::Route53Resolver::ResolverRule", "AWS::Route53Resolver::ResolverRuleAssociation",
    "AWS::S3::AccessPoint", "AWS::SageMaker::DataQualityJobDefinition", "AWS::SageMaker::ModelBiasJobDefinition", "AWS::SageMaker::ModelExplainabilityJobDefinition",
    "AWS::SageMaker::ModelQualityJobDefinition", "AWS::SageMaker::MonitoringSchedule", "AWS::SNS::Topic", "AWS::SQS::Queue", "AWS::SSM::Parameter",
    "AWS::StepFunctions::Activity",
];

/// `GetAtts._process_schema`: objects are walked into, arrays of objects or arrays skipped, a `$ref` resolved
/// (local `#/definitions/...` only; anything else, or a deep chain, answers `None`), every other leaf kept.
fn walk_property(root: &Json, obj: &Json, path: &str, out: &mut Vec<String>, depth: usize) -> Option<()> {
    if depth > 24 {
        return None;
    }
    let types: Vec<&str> = match obj.get("type") {
        Some(Json::Arr(a)) => a.iter().filter_map(Json::as_str).collect(),
        Some(x) => x.as_str().into_iter().collect(),
        None => Vec::new(),
    };
    if types.contains(&"object") {
        if let Some(Json::Obj(props)) = obj.get("properties") {
            for (k, v) in props {
                walk_property(root, v, &format!("{path}.{k}"), out, depth + 1)?;
            }
        }
    } else if types.contains(&"array") {
        if obj.get("items").and_then(|i| i.get("type")).and_then(Json::as_str).is_some_and(|t| t == "object" || t == "array") {
            return Some(());
        }
        if !out.iter().any(|n| n == path) {
            out.push(path.to_string());
        }
    } else if let Some(r) = obj.get("$ref").and_then(Json::as_str).filter(|r| !r.is_empty()) {
        let mut target = root;
        for part in r.strip_prefix("#/")?.split('/') {
            target = target.get(part)?;
        }
        walk_property(root, target, path, out, depth + 1)?;
    } else if !out.iter().any(|n| n == path) {
        out.push(path.to_string());
    }
    Some(())
}

/// `GetAtts(schema).attrs` in us-east-1 for the plain case: the `readOnlyProperties` pointers as dotted names, in
/// order. `None` (left silent) for the types cfn-lint builds another way (all properties, `_all_property_types`, exceptions, stack
/// outputs, custom and module types; SAM types have their own schema in `providers/sam.json`), a type with no schema, regions set in the template, and names
/// that are not plain (a regex character other than `.`).
fn getatt_names(ty: &str, default_region: bool) -> Option<Vec<String>> {
    let other = ["AWS::CloudFormation::Stack", "AWS::Serverless::Application", "AWS::ServiceCatalog::CloudFormationProvisionedProduct", "AWS::CloudFormation::CustomResource"];
    if default_region && ALL_PROPERTIES.contains(&ty) && crate::providers::has_type("us-east-1", ty) {
        let schema = crate::providers::schema("us-east-1", ty)?;
        let mut out: Vec<String> = Vec::new();
        for (name, value) in schema.get("properties").and_then(|p| if let Json::Obj(o) = p { Some(o) } else { None })? {
            walk_property(schema, value, name, &mut out, 0)?;
        }
        return out.iter().all(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')).then_some(out);
    }
    if !default_region || ALL_PROPERTIES.contains(&ty) || GETATT_EXCEPTIONS.contains(&ty) || other.contains(&ty) || ["Custom::", "Module"].iter().any(|p| ty.starts_with(p)) || ty.ends_with("::MODULE") {
        return None;
    }
    if !crate::providers::has_type("us-east-1", ty) {
        return None;
    }
    let schema = crate::providers::schema("us-east-1", ty)?;
    if schema.get("typeName").and_then(Json::as_str) != Some(ty) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(Json::Arr(ro)) = schema.get("readOnlyProperties") {
        for pointer in ro {
            let name = pointer.as_str()?.split('/').skip(2).collect::<Vec<_>>().join(".");
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_') {
                return None;
            }
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    // cfn-lint 1.64 `attributes_type`: SAM keeps the logical ID on the resource it generates, and its own schema has
    // no attributes for this type
    if out.is_empty() && ty == "AWS::Serverless::WebFunction" {
        return getatt_names("AWS::Lambda::WebFunction", default_region);
    }
    Some(out)
}

/// `re.fullmatch(key, name)` for a key of letters, digits, `_` and `.` (any character but a newline).
fn fullmatch_dotted(key: &str, name: &str) -> bool {
    key.chars().count() == name.chars().count() && key.chars().zip(name.chars()).all(|(k, n)| if k == '.' { n != '\n' } else { k == n })
}

/// E1010 `GetAtt.fn_getatt`: `BaseFn.validate` against `getatt.json`, the "not a valid GetAtt" check of a list
/// shorter than two, then the resource name (`getatt_resource`). An error that answers "unknown" is left silent
/// (cfn-lint runs the E1040 format rule there).
pub fn fn_getatt<'t>(hooks: &dyn Hooks, schema: &Json, types: &[String], direct: bool, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(t) = TARGETS.with(|t| t.borrow().clone()) else { return Vec::new() };
    let Some(entry) = inst.node.entries().first() else { return Vec::new() };
    let errs = base_fn(hooks, "fn_getatt", types, inst, ctx);
    let (value, indexed) = match py(&entry.1) {
        Py::Str(s) => (Some(s.splitn(2, '.').map(|p| Some(p.to_string())).collect::<Vec<_>>()), false),
        // `!GetAtt a.b` loads as a list whose items carry no position: cfn-lint points at the nearest key that has one
        Py::List(_) => (Some(entry.1.items().iter().map(str_of).collect()), crate::schema::key_position(entry).is_some() || entry.1.items().first().is_none_or(|i| (i.start, i.end) != (entry.1.start, entry.1.end))),
        _ => (None, false),
    };
    let value = value.map(|v| sam_getatt(&t, v));
    let mk = |message: String, index: bool| {
        let mut e = VError::new(message);
        e.path.push_back(Seg::Key(entry));
        if index {
            e.path.push_back(Seg::Index(0));
        }
        e.keyword = Some("fn_getatt".into());
        e.rule = Some("E1010");
        e
    };
    if let Some(v) = &value
        && v.len() < 2
    {
        return vec![mk(format!("{} is not a valid GetAtt. It must specify a resource and an attribute name", inst.py().repr()), false)];
    }
    if !errs.is_empty() {
        return if errs.iter().any(|e| e.unknown) { Vec::new() } else { errs };
    }
    // `Fn::GetAtt: null` passes `getatt.json` (cfn-lint skips None), then `value[0]` raises (Linux lot 3028 lo/008620)
    if matches!(py(&entry.1), Py::None) {
        let mut e = mk("Exception \"'NoneType' object is not subscriptable\" raised while validating 'fn_getatt'".into(), false);
        e.path.clear();
        return vec![e];
    }
    if let Some((m, raised, index)) = getatt_odd(&t, &entry.1) {
        // the attribute `{"Ref": "AWS::Region"}` resolves through `Conditions.satisfiable(status, ref_values)`: a pinned
        // condition whose Equals compare something other than a `Ref` raises `UnknownSatisfisfaction`, nothing is
        // yielded (Linux lot 3023 lo/008294: `Fn::If [isPrimary, …]`, isPrimary comparing an `Fn::FindInMap`)
        if index && !raised && pinned_unknown(ctx) {
            return Vec::new();
        }
        let mut e = mk(if raised { format!("Exception {} raised while validating 'fn_getatt'", py_repr(&m)) } else { m }, false);
        if raised {
            e.path.clear();
        }
        if index {
            e.path.push_back(Seg::Index(1));
        }
        return vec![e];
    }
    if let Some(first) = entry.1.items().first().filter(|f| matches!(is_function(&Inst::of(f)), Some(("Ref", _)))) {
        getatt_ref_name(&t, first, ctx);
        return getatt_ref_pseudo(&t, first, ctx).into_iter().map(|m| mk(m, indexed)).collect();
    }
    // a string value, or the parts of `!GetAtt a.b`: json still shows the index cfn-lint's path ends with, though it
    // points at nothing with a position (a string's resource name is `None`: its `deque([fn.name, None])`)
    let string = matches!(py(&entry.1), Py::Str(_));
    match value.as_ref().and_then(|v| getatt_resource(&t, v)) {
        Some((m, false)) => {
            let mut e = mk(m, indexed);
            if !indexed {
                e.json_tail = vec![crate::rules::seg_of(&if string { Py::None } else { Py::Int(0) })];
            }
            vec![e]
        }
        // `deque([fn.name, 1])`: on a string value the index points nowhere and cfn-lint falls back to the key
        Some((m, true)) => {
            let mut e = mk(m, false);
            if indexed && matches!(py(&entry.1), Py::List(_)) {
                e.path.push_back(Seg::Index(1));
            } else {
                e.json_tail = vec![crate::rules::PathSeg::Num("1".into())];
            }
            vec![e]
        }
        None => match direct.then(|| getatt_type(&t, value.as_deref(), types)).flatten() {
            Some(m) => vec![mk(format!("{} is not of type {m}", inst.py().repr()), false)],
            // E1040, a child rule of `GetAtt`
            None => value.as_deref().map(|v| getatt_format(&t, schema, v)).unwrap_or_default(),
        },
    }
}

/// Whether a condition the context pins (the resource's `Condition`, an `Fn::If` on the path, one `properties` resolved
/// on the way) makes `Conditions.satisfiable` raise for a resolved value: its Equals compare something other than a
/// `Ref`, or it is not ported.
fn pinned_unknown(ctx: &Ctx) -> bool {
    let mut names: Vec<Option<&str>> = Vec::new();
    if let Some(Seg::Key((k, _))) = ctx.path.first()
        && k.as_str() == Some("Resources")
        && let Some(Seg::Key((_, item))) = ctx.path.get(1)
        && let Some(c) = item.get("Condition")
    {
        names.push(c.as_str());
    }
    for p in &ctx.path {
        if let Seg::Key((k, v)) = p {
            if k.as_str() == Some("Fn::If") {
                names.push(v.items().first().and_then(|c| c.as_str()));
            } else if v.is_map() && v.entries().len() == 1 && let Some(f) = v.get("Fn::If") {
                names.push(f.items().first().and_then(|c| c.as_str()));
            }
        }
    }
    names.into_iter().any(|c| c.and_then(crate::rules_resources::condition_refs).is_none())
}

/// `_schema_comparer._backwards_compatibility`.
fn compat(f: &str) -> &str {
    if f == "AWS::EC2::SecurityGroup.GroupId" { "AWS::EC2::SecurityGroup.Id" } else { f }
}

/// `compare_schemas` for a source with a string `format`: `None` when the formats match (or the destination is odd
/// enough that cfn-lint would raise: left silent), else the destination's formats (`format`, then `anyOf` formats).
fn format_mismatch(source: &str, dest: &Json) -> Option<Option<Vec<String>>> {
    let f = compat(source);
    let mut all = Vec::new();
    // cfn-lint 1.64 `_formats_match`: a strict network value also fits the non-strict format of the same family
    let fits = |d: &str| compat(d) == f || matches!((f, d), ("ipv4-network", "ipv4-network-non-strict") | ("ipv6-network", "ipv6-network-non-strict"));
    match dest.get("format") {
        Some(Json::Str(d)) if fits(d) => return Some(None),
        Some(Json::Str(d)) if !d.is_empty() => all.push(compat(d).to_string()),
        Some(Json::Str(_)) | None => {}
        Some(_) => return None,
    }
    if let Some(any) = dest.get("anyOf") {
        let Json::Arr(any) = any else { return None };
        for s in any {
            let Json::Obj(_) = s else { return None };
            match s.get("format") {
                // `_formats_match(source, subschema["format"])`: the format as written (no backwards compatibility)
                Some(Json::Str(d)) if d == f || matches!((f, d.as_str()), ("ipv4-network", "ipv4-network-non-strict") | ("ipv6-network", "ipv6-network-non-strict")) => return Some(None),
                Some(Json::Str(d)) => all.push(d.clone()),
                Some(_) => return None,
                None => {}
            }
        }
    }
    Some(Some(all))
}

/// `resolver.resolve_cfn_pointer` (`_walk_cfn_pointer`) in a resource schema: `$ref` first, then `properties`
/// (`*` takes `items`), falling back to `anyOf`/`allOf`/`oneOf`. `None` where cfn-lint raises.
fn cfn_pointer<'a>(root: &'a Json, doc: &'a Json, ptr: &[&str], depth: usize) -> Option<&'a Json> {
    if depth > 48 {
        return None;
    }
    if let Some(r) = doc.get("$ref") {
        let mut target = root;
        for part in r.as_str()?.strip_prefix("#/")?.split('/') {
            target = target.get(part)?;
        }
        return cfn_pointer(root, target, ptr, depth + 1);
    }
    let Some((point, rest)) = ptr.split_first() else { return Some(doc) };
    let next = if *point == "*" && doc.get("items").is_some() { doc.get("items") } else { doc.get("properties").and_then(|p| p.get(point)) };
    if let Some(found) = next.and_then(|n| cfn_pointer(root, n, rest, depth + 1)) {
        return Some(found);
    }
    for c in ["anyOf", "allOf", "oneOf"] {
        if let Some(Json::Arr(list)) = doc.get(c) {
            for i in list {
                if let Some(found) = cfn_pointer(root, i, ptr, depth + 1) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// `GetAttFormat` and `RefFormat` check every group of regions that share a schema, and the runner drops repeated
/// matches. Only us-east-1's schema is followed here, so the check runs when some region given shares that schema:
/// its group then reports exactly what us-east-1 would. Regions with other schemas can add findings, never take one
/// away (awsct ELBWithLockedDownAutoScaledInstances: `.cfnlintrc` regions us-east-1 and us-west-2 still give E1040).
fn default_schema_region(t: &Targets, ty: &str) -> bool {
    !default_regions(t, ty).is_empty()
}

/// The regions, in the order given, whose group holds us-east-1's schema for `ty`. Inside a resource's `Properties`
/// cfn-lint first splits the regions by the containing resource's type (`get_resource_schemas_by_regions` in
/// `ResourceType`), so only regions that have that type too are left.
fn default_regions(t: &Targets, ty: &str) -> Vec<String> {
    if !t.default_region {
        return Vec::new();
    }
    let container = CONTAINER.with(|c| c.borrow().clone());
    let generation = crate::providers::run_regions_generation();
    let key = (container, ty.to_string());
    if let Some(found) = GROUPS.with(|g| {
        let g = g.borrow();
        (g.0 == generation).then(|| g.1.get(&key).cloned()).flatten()
    }) {
        return found;
    }
    let shares = |r: &String| crate::providers::same_schema_as_default(r, ty) && key.0.as_deref().is_none_or(|c| crate::providers::same_schema_as_default(r, c));
    let found: Vec<String> = crate::providers::run_regions().into_iter().filter(shares).collect();
    GROUPS.with(|g| {
        let mut g = g.borrow_mut();
        if g.0 != generation {
            *g = (generation, HashMap::new());
        }
        g.1.insert(key, found.clone());
    });
    found
}

type Groups = (usize, HashMap<(Option<String>, String), Vec<String>>);

thread_local! {
    /// The type of the resource whose `Properties` are being validated (E3002), if any.
    static CONTAINER: RefCell<Option<String>> = const { RefCell::new(None) };
    /// `default_regions` by (containing type, type), for one `set_run_regions`.
    static GROUPS: RefCell<Groups> = RefCell::new((usize::MAX, HashMap::new()));
}

/// Runs `f` with `ty` as the containing resource type for the region groups above.
pub fn in_resource<R>(ty: &str, f: impl FnOnce() -> R) -> R {
    let old = CONTAINER.with(|c| c.replace(Some(ty.to_string())));
    let out = f();
    CONTAINER.with(|c| *c.borrow_mut() = old);
    out
}

/// What `compare_schemas` reads of the place: its `format`, else those of its `anyOf` (1.64), and how the message shows it.
fn place_formats(place: &Json) -> Option<(Vec<&str>, String)> {
    match place.get("format") {
        Some(Json::Str(f)) if !f.is_empty() => Some((vec![f], py_repr(compat(f)))),
        Some(_) => None,
        None => {
            let formats: Vec<&str> = place.get("anyOf")?.items().iter().filter_map(|s| s.get("format").and_then(Json::as_str)).collect();
            let shown = formats.iter().map(|f| py_repr(compat(f))).collect::<Vec<_>>().join(", ");
            (!formats.is_empty()).then(|| (formats, format!("[{shown}]")))
        }
    }
}

/// `compare_schemas`: an error when `dest` fits none of the place's formats (the last one's comparison is shown).
fn format_error<'t>(rule: &'static str, what: String, (formats, shown): (Vec<&str>, String), dest: &Json) -> Vec<VError<'t>> {
    let mut with = String::new();
    for f in formats {
        let Some(Some(found)) = format_mismatch(f, dest) else { return Vec::new() };
        let list: Vec<String> = found.iter().map(|f| py_repr(f)).collect();
        with = if list.is_empty() { String::new() } else { format!(" with formats [{}]", list.join(", ")) };
    }
    vec![VError { rule: Some(rule), ..VError::new(format!("{what}{with} does not match destination format of {shown}")) }]
}

/// Resource types whose attributes are the outputs of something else.
const UNTYPED_GETATT: [&str; 4] = ["AWS::CloudFormation::CustomResource", "AWS::CloudFormation::Stack", "AWS::Serverless::Application", "AWS::ServiceCatalog::CloudFormationProvisionedProduct"];

/// E1040 `GetAttFormat.validate`: the place's `format` against the format of the attribute's schema.
fn getatt_format<'t>(t: &Targets, schema: &Json, value: &[Option<String>]) -> Vec<VError<'t>> {
    let [Some(resource), Some(attr)] = value else { return Vec::new() };
    if !reported("E1040") {
        return Vec::new();
    }
    let Some((_, ty)) = t.types.iter().rev().find(|(n, _)| n == resource) else { return Vec::new() };
    if !default_schema_region(t, ty) {
        return Vec::new();
    }
    if UNTYPED_GETATT.contains(&ty.as_str()) || ty.starts_with("Custom::") || (ty == "AWS::SSM::Parameter" && attr == "Value") {
        return Vec::new();
    }
    let Some(names) = getatt_names(ty, true) else { return Vec::new() };
    // an attribute the type lacks gets here only unchecked (composite validation, a name another module's name starts):
    // `get_atts(region)[attr]` raises
    let Some(name) = names.iter().rev().find(|n| fullmatch_dotted(n, attr)) else {
        let mut e = VError::new(format!("Exception {} raised while validating 'fn_getatt'", py_repr(&py_repr(attr))));
        e.keyword = Some("fn_getatt".into());
        e.rule = Some("E1010");
        return vec![e];
    };
    let Some(formats) = place_formats(schema) else { return Vec::new() };
    let Some(root) = crate::providers::schema("us-east-1", ty) else { return Vec::new() };
    let ptr: Vec<&str> = name.split('.').collect();
    let Some(dest) = cfn_pointer(root, root, &ptr, 0) else { return Vec::new() };
    format_error("E1040", format!("{{'Fn::GetAtt': [{}, {}]}}", py_repr(resource), py_repr(attr)), formats, dest)
}

/// `GetAtt.fn_getatt` in unresolvable mode (composite keywords, `CfnLintJsonSchema` rules): `BaseFn.validate` gives
/// up ("unknown"), so the format rule E1040 runs on the plain value and its errors replace the unknown one.
pub fn getatt_unresolvable<'t>(schema: &Json, inst: Inst<'t>) -> Vec<VError<'t>> {
    let Some(t) = TARGETS.with(|t| t.borrow().clone()) else { return Vec::new() };
    let Some((_, v)) = inst.node.entries().first() else { return Vec::new() };
    let value: Vec<Option<String>> = match py(v) {
        Py::Str(s) => s.splitn(2, '.').map(|p| Some(p.to_string())).collect(),
        Py::List(_) => v.items().iter().map(str_of).collect(),
        _ => return Vec::new(),
    };
    let value = sam_getatt(&t, value);
    // cfn-lint 1.63 `GetAttFormat.validate` returns on a resource the template lacks (1.61 raised KeyError there:
    // Linux lot 3022 lo/003511, SNS `Topic: !GetAtt Missing.Arn`)
    getatt_format(&t, schema, &value)
}

/// E1041 `RefFormat.validate`, after `Ref.ref` let a resource name through: the place's `format` against the
/// format of the resource's `primaryIdentifier` (a security group: `.Id` with `VpcId`, else `.Name`).
pub fn ref_format<'t>(schema: &Json, types: &[String], inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(formats) = place_formats(schema) else { return Vec::new() };
    let Some(t) = TARGETS.with(|t| t.borrow().clone()) else { return Vec::new() };
    let Some((_, v)) = inst.node.entries().first() else { return Vec::new() };
    let Some(name) = str_of(v) else { return Vec::new() };
    if !reported("E1041") || t.parameters.iter().any(|(p, _)| *p == name) {
        return Vec::new();
    }
    let Some((_, ty)) = t.types.iter().rev().find(|(n, _)| *n == name) else { return Vec::new() };
    if !default_schema_region(&t, ty) {
        return Vec::new();
    }
    if ty.starts_with("Custom::") || ty == "AWS::CloudFormation::CustomResource" || ty.ends_with("::MODULE") {
        return Vec::new();
    }
    // `Ref.ref` stops before its child rules when the place takes no scalar
    if !types.is_empty() && types.iter().all(|x| !["string", "boolean", "integer", "number"].contains(&x.as_str())) {
        return Vec::new();
    }
    if !crate::providers::has_type("us-east-1", ty) {
        return Vec::new();
    }
    let Some(root) = crate::providers::schema("us-east-1", ty) else { return Vec::new() };
    let string = Json::Obj(vec![("type".into(), Json::Str("string".into()))]);
    let empty = Json::Obj(Vec::new());
    let dest = match root.get("primaryIdentifier") {
        Some(Json::Arr(ids)) if ids.len() > 1 => &string,
        Some(Json::Arr(ids)) if ids.len() == 1 => {
            let Some(p) = ids[0].as_str() else { return Vec::new() };
            let parts: Vec<&str> = p.trim_start_matches('/').split('/').skip(1).collect();
            let Some(d) = cfn_pointer(root, root, &parts, 0) else { return Vec::new() };
            d
        }
        Some(Json::Arr(_)) | None => &empty,
        Some(_) => return Vec::new(),
    };
    let sg;
    let dest = if ty == "AWS::EC2::SecurityGroup" {
        // (us-east-1's `/properties/Id` has the `anyOf` that cfn-lint pops)
        let vpc = t.sg_vpc.iter().find(|(n, _)| *n == name).and_then(|(_, v)| match v {
            Vpc::Is(v) => *v,
            Vpc::Depends(group) => vpc_under(group, ctx),
        });
        let Some(vpc) = vpc else { return Vec::new() };
        let f = if vpc { "AWS::EC2::SecurityGroup.Id" } else { "AWS::EC2::SecurityGroup.Name" };
        sg = Json::Obj(vec![("format".into(), Json::Str(f.into()))]);
        &sg
    } else {
        dest
    };
    format_error("E1041", format!("{{'Ref': {}}}", py_repr(&name)), formats, dest)
}

/// `GetAtt._resolve_getatt` on a list whose items are not both strings (`ref.json` lets a number or boolean pass as
/// a string): the resource name against the enum (no position of its own: the key), `startswith` raising on it when the
/// template has modules, `regex.fullmatch` raising on a non-string attribute, and an attribute `{"Ref": "AWS::Region"}`
/// resolved to the default region. Returns (message, raised, at item 1); anything else (`None`, language extensions) is
/// left to the plain path.
fn getatt_odd(t: &Targets, value: &Node) -> Option<(String, bool, bool)> {
    let [r, a] = value.items() else { return None };
    if lang_ext() {
        return None;
    }
    let scalar = |n: &Node| match py(n) {
        Py::Int(_) | Py::BigInt(_) => Some("int"),
        Py::Bool(_) => Some("bool"),
        Py::Float(_) => Some("float"),
        _ => None,
    };
    let Py::Str(name) = py(r) else {
        if !t.modules.is_empty() {
            let tn = if matches!(py(r), Py::None) { Some("NoneType") } else { scalar(r) };
            return tn.map(|tn| (format!("'{tn}' object has no attribute 'startswith'"), true, false));
        }
        scalar(r)?;
        let list: Vec<String> = t.resources.iter().map(|x| py_repr(x)).collect();
        return Some((format!("{} is not one of [{}]", Inst::of(r).py().repr(), list.join(", ")), false, false));
    };
    // a dynamic reference passes the name check (a "function"), then `Resources[name]` raises `KeyError` (pc-3030
    // lo/005162, lo/009657)
    if dyn_ref(&name) {
        return Some((py_repr(&name), true, false));
    }
    if t.modules.iter().any(|m| name.starts_with(m.as_str()) && *name != **m) {
        return None;
    }
    let (_, ty) = t.types.iter().rev().find(|(n, _)| *n == *name)?;
    let attrs = if stack_outputs(ty, t.default_region) { vec!["Outputs..*".to_string()] } else { getatt_names(ty, t.default_region)? };
    if attrs.is_empty() {
        return None;
    }
    // `regex.fullmatch` on a null attribute raises the same way (probe e3022gv.yaml)
    if let Some(tn) = scalar(a).or_else(|| matches!(py(a), Py::None).then_some("NoneType")) {
        return Some((format!("a bytes-like object is required, not '{tn}'"), true, false));
    }
    let [(k, v)] = a.entries() else { return None };
    if str_of(k).as_deref() != Some("Ref") || str_of(v).as_deref() != Some("AWS::Region") {
        return None;
    }
    // `Ref AWS::Region` resolves to each region given; only the lone default region is followed
    if default_regions(t, ty) != ["us-east-1"] || crate::providers::run_regions() != ["us-east-1"] {
        return None;
    }
    let list: Vec<String> = attrs.iter().map(|k| py_repr(k)).collect();
    Some((format!("'us-east-1' is not one of [{}] in ['us-east-1'] when {} is resolved", list.join(", "), Inst::of(a).py().repr()), false, true))
}

/// The strict type check at the end of `GetAtt._resolve_getatt`: the `type` of the attribute's schema
/// (`resolve_cfn_pointer`) against the place's `type`, skipped when the place takes a boolean or integer. Returns the place's types as cfn-lint prints them.
fn getatt_type(t: &Targets, value: Option<&[Option<String>]>, types: &[String]) -> Option<String> {
    let [Some(name), Some(attribute)] = value? else { return None };
    let (_, ty) = t.types.iter().rev().find(|(n, _)| n == name)?;
    if !default_schema_region(t, ty) {
        return None;
    }
    if types.is_empty() || types.iter().any(|x| x == "boolean" || x == "integer") || UNTYPED_GETATT.contains(&ty.as_str()) || ty.starts_with("Custom::") {
        return None;
    }
    let names = getatt_names(ty, t.default_region)?;
    let name = names.iter().rev().find(|n| fullmatch_dotted(n, attribute))?;
    let root = crate::providers::schema("us-east-1", ty)?;
    let docdb_port = Json::Str("string".into());
    let own = if ty == "AWS::DocDB::DBCluster" && attribute == "Port" { &docdb_port } else { cfn_pointer(root, root, &name.split('.').collect::<Vec<_>>(), 0)?.get("type")? };
    let own: Vec<&str> = match own {
        Json::Arr(a) => a.iter().filter_map(Json::as_str).collect(),
        x => vec![x.as_str()?],
    };
    if own.iter().any(|o| types.iter().any(|x| x == o)) {
        return None;
    }
    Some(types.iter().map(|x| py_repr(x)).collect::<Vec<_>>().join(", "))
}

/// `Sub._validate_string` on a `${name.attr}` that is not a resource name: `{"Fn::GetAtt": name}` against
/// `{"type": ["string"]}`, reported at `Fn::Sub` (`_clean_error_sub`). `_is_sam_stage_ref` names are skipped.
fn sub_getatt<'t>(t: &Targets, p: &str, entry: &'t (Node, Node), allowed: bool) -> Vec<VError<'t>> {
    static PAT: std::sync::OnceLock<crate::pyre::Regex> = std::sync::OnceLock::new();
    const PATTERN: &str = r"^[a-zA-Z0-9]+\..+$";
    let ty = |n: &str| t.types.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    if let Some((api, "Stage")) = p.rsplit_once('.')
        && ty(api).is_some_and(|x| x == "AWS::Serverless::Api" || x == "AWS::Serverless::HttpApi")
        && ty(&format!("{api}Stage")).is_some_and(|x| x == "AWS::ApiGateway::Stage" || x == "AWS::ApiGatewayV2::Stage")
    {
        return Vec::new();
    }
    if dyn_ref(p) {
        return Vec::new();
    }
    let message = if !allowed {
        // where `Fn::GetAtt` is no function (`Fn::ImportValue`), `{"Fn::GetAtt": "A.B"}` is a plain mapping
        Some(format!("{} is not of type 'string'", py_repr(p)))
    } else if !PAT.get_or_init(|| crate::pyre::Regex::new(PATTERN).expect("pattern")).search(p) {
        Some(format!("{} does not match {}", py_repr(p), py_repr(PATTERN)))
    } else {
        let v = sam_getatt(t, p.splitn(2, '.').map(|x| Some(x.to_string())).collect());
        // the strict type check against `{"type": ["string"]}`, the instance's repr replaced by the name's
        getatt_resource(t, &v).map(|(m, _)| m).or_else(|| getatt_type(t, Some(&v), &["string".to_string()]).map(|m| format!("{} is not of type {m}", py_repr(p))))
    };
    message
        .map(|m| {
            let mut e = VError::new(m);
            e.path.push_back(Seg::Key(entry));
            e.keyword = Some("fn_sub".into());
            e.rule = Some("E1019");
            e
        })
        .into_iter()
        .collect()
}

/// cfn-lint's runner drops a match at `Resources/<name>/...` when that resource lists the rule in its
/// `Metadata: cfn-lint: config: ignore_checks`, unless a template `mandatory_checks` prefix keeps it.
pub fn suppressed(_template: &Node, rule: &str, path: &[Seg]) -> bool {
    if !UNPROVEN.contains(&rule) && !PROVEN.contains(&rule) && !crate::rules_fnval::owns(rule) {
        return false;
    }
    crate::rules_resources::ignored_by_resource(rule, path)
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (snip14/ref1.yaml).
    use crate::load::load;

    fn lint(text: &str, rule: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut v: Vec<String> = crate::rules::run(&t).iter().filter(|f| f.rule == rule).map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message)).collect();
        v.sort();
        v
    }

    #[test]
    fn ref_names_and_types() {
        let y = "Parameters:\n  Subnets:\n    Type: List<AWS::EC2::Subnet::Id>\n  Name:\n    Type: String\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref Missing\n  Group:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: {Ref: Subnets}\n      VpcId: {Ref: [a]}\n  Sub:\n    Type: AWS::EC2::Subnet\n    Properties:\n      VpcId: !Ref Name\n      CidrBlock: 10.0.0.0/24\n      Tags: {Ref: Name}\n  Topic:\n    Type: AWS::SNS::Topic\n    Properties:\n      Tags: !Ref Bucket\n      TopicName: !Ref AWS::NotificationARNs\n";
        let refs = "['Subnets', 'Name', 'Bucket', 'Group', 'Sub', 'Topic', 'AWS::AccountId', 'AWS::NoValue', 'AWS::NotificationARNs', 'AWS::Partition', 'AWS::Region', 'AWS::StackId', 'AWS::StackName', 'AWS::URLSuffix']";
        assert_eq!(
            lint(y, "E1020"),
            [
                format!("10:7:10:17:'Missing' is not one of {refs}"),
                "14:7:14:23:{'Ref': 'Subnets'} is not of type 'string'".into(),
                "15:15:15:18:['a'] is not of type 'string'".into(),
                format!("15:15:15:18:['a'] is not one of {refs}"),
                "21:7:21:11:{'Ref': 'Name'} is not of type 'array'".into(),
                "25:7:25:11:{'Ref': 'Bucket'} is not of type 'array'".into(),
                "26:7:26:16:{'Ref': 'AWS::NotificationARNs'} is not of type 'string'".into(),
            ]
        );
    }

    #[test]
    fn functions_through_their_schemas() {
        // cfn-lint 1.61.0 on snip17/fn1.yaml: a nested function's errors go to the outer function's
        // rule (Fn::Cidr inside Fn::Select is E1017), those of a nested `Ref` stay E1020
        let y = "Parameters:\n  Subnets:\n    Type: List<AWS::EC2::Subnet::Id>\n  Name:\n    Type: String\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Join ['-', [!Ref Missing, !Ref Subnets, {Ref: [a]}]]\n      Tags:\n        - Key: !Select [3, [a, b]]\n          Value: !Base64 [x]\n  Vpc:\n    Type: AWS::EC2::VPC\n    Properties:\n      CidrBlock: !Select [0, !Cidr [10.0.0.0/16, 300, 8]]\n      Tags: !Join [',', [a]]\n  Sub:\n    Type: AWS::EC2::Subnet\n    Properties:\n      VpcId: !Select [0, !Split [',', !Ref Nope]]\n      CidrBlock: !ImportValue [a]\n      AvailabilityZone: !FindInMap [M, !Ref Name]\n";
        let refs = "['Subnets', 'Name', 'Bucket', 'Vpc', 'Sub', 'AWS::AccountId', 'AWS::NoValue', 'AWS::NotificationARNs', 'AWS::Partition', 'AWS::Region', 'AWS::StackId', 'AWS::StackName', 'AWS::URLSuffix']";
        let mut all: Vec<String> = ["E1011", "E1016", "E1017", "E1020", "E1021", "E1022"].iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
        all.sort();
        assert_eq!(
            all,
            [
                "E1011:24:7:24:23:expected minimum item count: 3, found: 2".to_string(),
                "E1016:23:7:23:16:['a'] is not of type 'string'".into(),
                "E1017:12:11:12:14:3 is greater than the maximum of 1".into(),
                "E1017:17:7:17:16:300 is greater than the maximum of 256".into(),
                "E1020:10:46:10:58:{'Ref': 'Subnets'} is not of type 'string'".into(),
                "E1020:10:61:10:64:['a'] is not of type 'string'".into(),
                format!("E1020:10:61:10:64:['a'] is not one of {refs}"),
                format!("E1020:10:7:10:17:'Missing' is not one of {refs}"),
                format!("E1020:22:7:22:12:'Nope' is not one of {refs}"),
                "E1021:13:11:13:16:['x'] is not of type 'string'".into(),
                "E1022:18:7:18:11:{'Fn::Join': [',', ['a']]} is not of type 'array'".into(),
            ]
        );
    }

    #[test]
    fn getatt_types_and_odd_items_match_cfn_lint() {
        // tests/fn53/getatt.out: cfn-lint 1.61.0 (-f parseable, snip53): `_all_property_types`
        // attributes with their own type, a number or boolean as resource or attribute, `{"Ref": "AWS::Region"}`.
        let y = include_str!("../tests/fn53/getatt.yaml");
        let mut want: Vec<String> = include_str!("../tests/fn53/getatt.out").lines().map(|l| l.splitn(7, ':').collect::<Vec<_>>()).map(|p| format!("{}:{}:{}:{}:{}:{}", p[5], p[1], p[2], p[3], p[4], p[6])).collect();
        want.sort();
        let mut got: Vec<String> = ["E1010", "E6101"].iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
        got.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn getatt_resource_and_attribute_match_cfn_lint() {
        // tests/fn30/*.out: cfn-lint 1.61.0 (-f parseable, snip30) on the same templates, the
        // E1010/E1019/E1022 lines, the attribute of a type in `_all_property_types` (AWS::SQS::Queue) included.
        for (y, out) in [(include_str!("../tests/fn30/g1.json"), include_str!("../tests/fn30/g1.out")), (include_str!("../tests/fn30/g2.yaml"), include_str!("../tests/fn30/g2.out")), (include_str!("../tests/fn30/g3.json"), include_str!("../tests/fn30/g3.out"))] {
            let mut want: Vec<String> = out.lines().map(|l| l.splitn(6, ':').collect::<Vec<_>>()).filter(|p| ["E1010", "E1019", "E1022"].contains(&p[4])).map(|p| format!("{}:{}:{}:{}:{}:{}", p[4], p[0], p[1], p[2], p[3], p[5])).collect();
            want.sort();
            let mut got: Vec<String> = ["E1010", "E1019", "E1022"].iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
            got.sort();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn getatt_type_and_region_scenarios_match_cfn_lint() {
        // tests/fn44/*.out: cfn-lint 1.61.0 (-f parseable, snip44). E1010: the strict type check of
        // `_resolve_getatt`; E3003: `Fn::Equals` of `Ref: AWS::Region`/`AWS::Partition`/`AWS::URLSuffix` is a free
        // symbol of the context's solver (no region pinned), so the false scenario drops the property.
        for (y, out, rule) in [(include_str!("../tests/fn44/getatt_type.yaml"), include_str!("../tests/fn44/getatt_type.out"), "E1010"), (include_str!("../tests/fn44/region_scen.yaml"), include_str!("../tests/fn44/region_scen.out"), "E3003"), (include_str!("../tests/fn44/rules_c.yaml"), include_str!("../tests/fn44/rules_c.out"), "E1020"), (include_str!("../tests/fn44/rules_d.yaml"), include_str!("../tests/fn44/rules_d.out"), "E1020")] {
            let tag = format!(":{rule}:");
            let mut want: Vec<String> = out.lines().filter(|l| l.contains(&tag)).map(|l| l.replacen(&tag, ":", 1)).collect();
            want.sort();
            assert!(!want.is_empty());
            assert_eq!(lint(y, rule), want);
        }
        // language extensions: a resolved `Fn::Sub` and the short form too (the key of a short form whose value the
        // expansion moved has no position, src/transform.rs `dict_set`); in a `Fn::ForEach` of `Conditions` as well
        for (y, out) in [
            (include_str!("../tests/fn44/lang_ext.yaml"), include_str!("../tests/fn44/lang_ext.out")),
            (include_str!("../tests/fn44/lang_cond_b.yaml"), include_str!("../tests/fn44/lang_cond_b.out")),
            (include_str!("../tests/fn44/lang_cond_c.yaml"), include_str!("../tests/fn44/lang_cond_c.out")),
        ] {
            let mut want: Vec<String> = out.lines().filter(|l| l.contains(":E1020:")).map(|l| l.replacen(":E1020:", ":", 1)).collect();
            want.sort();
            assert!(!want.is_empty());
            assert_eq!(lint(y, "E1020"), want);
        }
    }

    #[test]
    fn sub_literal_and_to_json_string_keys() {
        // 13/12 pc-3117 lo/005108, 000369, 003442: keys cfn-lint resolves before the FindInMap lookup
        let n = |y: &str| crate::load::load(&format!("v: {y}")).ok().flatten().unwrap().get("v").unwrap().clone();
        assert_eq!(super::sub_literal(&n("x")), Some("x".into()));
        assert_eq!(super::sub_literal(&n("['${Prefix}${Suffix}', {Suffix: Key1, Prefix: Top}]")), Some("TopKey1".into()));
        assert_eq!(super::sub_literal(&n("'${AWS::Region}'")), None);
        assert_eq!(super::sub_literal(&n("'${!Literal}'")), None);
        assert_eq!(super::sub_literal(&n("['${A}', {A: {Ref: B}}]")), None);
        assert_eq!(crate::transform::json_compact(&n("{To: Json, String: Function}")), r#"{"To":"Json","String":"Function"}"#);
    }

    #[test]
    fn find_in_map_keys_match_cfn_lint() {
        // tests/fn48/*.out: cfn-lint 1.61.0 (-f parseable, snip48): `find_in_map` resolution errors
        // for literal names and keys, pseudo-parameter keys, no mappings; a `DefaultValue` or `Fn::Transform` is silent
        for (y, out) in [(include_str!("../tests/fn48/findinmap.yaml"), include_str!("../tests/fn48/findinmap.out")), (include_str!("../tests/fn48/nomap.yaml"), include_str!("../tests/fn48/nomap.out"))] {
            let mut want: Vec<String> = out.lines().filter(|l| l.contains(":E1011:")).map(|l| l.replacen(":E1011:", ":", 1)).collect();
            want.sort();
            assert_eq!(lint(y, "E1011"), want);
        }
        // `SubNotJoin.validate` (I1022) raising on `value[0]`/`value[1]`: one `fn_join` error, beside the schema errors
        let out = include_str!("../tests/fn48/join_raise.out");
        let mut want: Vec<String> = out.lines().filter(|l| l.contains(":E1022:")).map(|l| l.replacen(":E1022:", ":", 1)).collect();
        want.sort();
        assert_eq!(lint(include_str!("../tests/fn48/join_raise.yaml"), "E1022"), want);
    }

    #[test]
    fn ref_of_a_function_matches_cfn_lint() {
        // tests/fn39/*.out: cfn-lint 1.61.0 (-f parseable, snip39), the E1020 lines. Left silent:
        // the own check of `Fn::GetStackOutput`'s arguments.
        for (y, out, skip) in [(include_str!("../tests/fn39/a.yaml"), include_str!("../tests/fn39/a.out"), ["-", "-"]), (include_str!("../tests/fn39/b.yaml"), include_str!("../tests/fn39/b.out"), ["18:", "18:"])] {
            let mut want: Vec<String> = out.lines().filter(|l| l.contains(":E1020:") && !skip.iter().any(|s| l.starts_with(s))).map(|l| l.replacen(":E1020:", ":", 1)).collect();
            want.sort();
            let mut got = lint(y, "E1020");
            got.sort();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn getazs_and_sub_match_cfn_lint() {
        // tests/fn19/*.out: cfn-lint 1.61.0 (-f parseable) on the same templates, the E1015/E1017/E1019-E1022 lines,
        // the exception of `Fn::Sub` of a number included (10/12). `${Nope.Arn}` (line 69) is the `Fn::GetAtt` check
        // of `Sub._validate_string`.
        for (y, out) in [(include_str!("../tests/fn19/az1.yaml"), include_str!("../tests/fn19/az1.out")), (include_str!("../tests/fn19/sub1.yaml"), include_str!("../tests/fn19/sub1.out")), (include_str!("../tests/fn19/ref2.yaml"), include_str!("../tests/fn19/ref2.out"))] {
            let rules = ["E1015", "E1017", "E1019", "E1020", "E1021", "E1022"];
            let mut want: Vec<String> = out.lines().map(|l| l.splitn(6, ':').collect::<Vec<_>>()).filter(|p| rules.contains(&p[4])).map(|p| format!("{}:{}:{}:{}:{}:{}", p[4], p[0], p[1], p[2], p[3], p[5])).collect();
            want.sort();
            let mut got: Vec<String> = rules.iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
            got.sort();
            assert_eq!(got, want);
        }
        assert_eq!(super::sub_parameters("${ a b }-${!x}-${AWS::Region}${\n}${a\nb}${c}"), ["a b", "AWS::Region", "c"]);
    }

    #[test]
    fn sam_module_names_and_free_equals_match_cfn_lint() {
        // tests/fn25/*.out: cfn-lint 1.61.0 (-f parseable). sam1: SAM's implicit resources join `refs` and every
        // `AWS::Serverless::*` name adds `^name.+` (an `anyOf`, its branches reported as E3030/E3031); the E3028 lines
        // under Metadata are not checked here (rule not ported). r1: `Fn::Equals` of a string and `Fn::FindInMap` is a
        // free condition symbol, so the `AWS::NoValue` branch of `Fn::If` leaves `Role` out (E3003).
        let rules = ["E1019", "E1020", "E3003", "E3030", "E3031"];
        for (y, out) in [(include_str!("../tests/fn25/sam1.yaml"), include_str!("../tests/fn25/sam1.out")), (include_str!("../tests/fn25/r1.yaml"), include_str!("../tests/fn25/r1.out"))] {
            let mut want: Vec<String> = out.lines().map(|l| l.splitn(6, ':').collect::<Vec<_>>()).filter(|p| rules.contains(&p[4])).map(|p| format!("{}:{}:{}:{}:{}:{}", p[4], p[0], p[1], p[2], p[3], p[5])).collect();
            want.sort();
            let mut got: Vec<String> = rules.iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
            got.sort();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn functions_in_other_sections_match_cfn_lint() {
        // tests/fn21/ctx1.out: cfn-lint 1.61.0 (-f parseable) on ctx1.yaml, its E10xx lines (Ref in Conditions without
        // resources, Metadata, AWS::CloudFormation::Init, CreationPolicy, UpdatePolicy, Export Name)
        let (y, out) = (include_str!("../tests/fn21/ctx1.yaml"), include_str!("../tests/fn21/ctx1.out"));
        let mut want: Vec<String> = out.lines().filter(|l| l.split(':').nth(4).is_some_and(|r| r.starts_with("E10"))).map(|l| l.splitn(6, ':').collect::<Vec<_>>()).map(|p| format!("{}:{}:{}:{}:{}:{}", p[4], p[0], p[1], p[2], p[3], p[5])).collect();
        want.sort();
        let mut got: Vec<String> = super::PROVEN.iter().flat_map(|r| lint(y, r).into_iter().map(move |l| format!("{r}:{l}"))).collect();
        got.sort();
        assert_eq!(got, want);
        assert_eq!(want.len(), 10);
    }

    #[test]
    fn ref_left_silent() {
        // a function or a dynamic reference as the value, a null
        let y = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: {Ref: {'Fn::Sub': x}}\n      AccelerateConfiguration: {AccelerationStatus: {Ref: '{{resolve:ssm:x}}'}}\n      ObjectLockEnabled: {Ref: null}\n";
        assert!(lint(y, "E1020").is_empty());
        // with the language extensions and SAM as well (cfn-lint 1.61.0, h3/ls.yaml)
        let y = "Transform: [AWS::LanguageExtensions, AWS::Serverless-2016-10-31]\nResources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref Missing\n";
        assert_eq!(lint(y, "E1020"), ["6:7:6:17:'Missing' is not one of ['B', 'AWS::AccountId', 'AWS::NoValue', 'AWS::NotificationARNs', 'AWS::Partition', 'AWS::Region', 'AWS::StackId', 'AWS::StackName', 'AWS::URLSuffix']"]);
    }
}
