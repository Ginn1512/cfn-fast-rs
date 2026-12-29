//! The values a function can take: cfn-lint's `Validator.resolve_value` and `jsonschema/_resolvers_cfn.py` (1.61.0),
//! shared by the `*Resolved` rules (src/rules_fnval.rs).
//!
//! Ported: `ref` with `Context.ref_value` for a parameter (`Parameter.ref_value`: every `AllowedValues` item,
//! else the `Default` (booleans as `true`/`false`), then `MinValue` and `MaxValue`, all through Python's `str`; list types split on `,` and
//! stripped; SSM types resolve to nothing) and the pseudo parameters that do not depend on the region
//! (`AWS::AccountId`, `AWS::StackName`; `AWS::NoValue` resolves to nothing), the regional ones; and, through [`value`]
//! with one region, `get_azs`, `select`, `split`, `join`, the plain-key case of `find_in_map` and the functions that
//! resolve to nothing. `Fn::Sub`, `Fn::If`, parameter sets of deployment files answer `None`: the caller stays silent
//! rather than guess.
use crate::load::{Kind, Node, Pos};

/// Where a value comes from in the template (start, end); `Pos::default()` for pseudo parameters.
pub type At = (Pos, Pos);
use crate::schema::{Inst, Py, is_function, py};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// One resolved value: a string, or a list of strings (`List<...>`, `CommaDelimitedList`).
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    List(Vec<String>),
}

/// What `ref_value` yields for a name, and `is_resolved_from_parameters` of the context it comes with.
pub struct Resolved {
    pub values: Vec<Val>,
    pub from_parameters: bool,
    /// Where each value comes from (`Parameters/<name>/Default`, `AllowedValues/<i>`...).
    pub at: Vec<At>,
}

#[derive(Default)]
struct Template {
    /// Parameters as `Context.parameters` builds them; `None` when a value cannot be told (a Python type whose `str`
    /// is not ported, `AllowedValues` that is not a list).
    parameters: HashMap<String, Option<Vec<(Val, At)>>>,
    /// Parameters whose `ref_value` raises: `for i, allowed_value in enumerate(self.allowed_values)` on a truthy
    /// number or bool `AllowedValues` (a non-list type keeps it as written; pc-208 lo/008087 `AllowedValues: 99999999999`)
    raising: HashMap<String, String>,
    /// `Rules` makes `satisfiable` solve them even without a condition; `AWS::LanguageExtensions` rewrites the
    /// template first.
    unsupported: bool,
    /// The template has `Rules` cfn-lint builds (its `AWS::LanguageExtensions` alone leaves `Parameters` as written: [`parameter_ref`]).
    rules: bool,
    /// The regions the values are resolved in; `None` when not known here.
    regions: Option<Vec<String>>,
    /// `Mappings` (for `find_in_map`), `None` when it is not a map or holds `Fn::Transform`.
    mappings: Option<Node>,
    /// `Template.is_cdk_template`.
    cdk: bool,
    /// `{"Conditions": ...}` of the template, for the scenarios of `get_object_without_conditions` (E2530).
    conditions_root: Option<Node>,
    /// Where a parameter value is reported, with the `value_path` json shows for it (`Parameters/<name>/Default`,
    /// `AllowedValues/<i>`, `MinValue`, `MaxValue`).
    value_paths: Vec<(At, Vec<crate::rules::PathSeg>, Option<String>)>,
}

/// Functions resolved and values made for one value before it is given up (cfn-lint reads at most 512 values of one).
const MOST_STEPS: usize = 500_000;

thread_local! {
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEMPLATE: RefCell<Option<Template>> = const { RefCell::new(None) };
}

/// Python's `str()` of a scalar, `None` for what is not ported (dates, maps, lists).
pub(crate) fn py_text(n: &Node) -> Option<String> {
    Some(match py(n) {
        Py::Str(s) => s.into_owned(),
        Py::None => "None".into(),
        // `str()` of a dict or a list is its `repr()` (mut2/lo/001024.json: a `Default` that is a function)
        p @ (Py::Bool(_) | Py::Int(_) | Py::BigInt(_) | Py::Float(_) | Py::List(_) | Py::Dict(_)) => p.repr(),
        _ => return None,
    })
}

/// `equals_string`, since cfn-lint 1.64.0 for `Default` and `AllowedValues`: `str()`, but a boolean is `true` or `false`
/// (seed 6471 lo/000184: `Default: true` in a `Fn::Sub`).
fn value_text(n: &Node) -> Option<String> {
    if let Py::Bool(b) = py(n) { Some(b.to_string()) } else { py_text(n) }
}

/// `_strip` then `equals_string`: list items of a list-typed parameter.
fn list_of(n: &Node) -> Option<Vec<String>> {
    match py(n) {
        Py::Str(s) => Some(s.split(',').map(|x| x.trim_matches(PY_SPACE).to_string()).collect()),
        _ => Some(vec![value_text(n)?]),
    }
}

/// Characters Python's `str.strip()` removes.
const PY_SPACE: &[char] = &[' ', '\t', '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x1f', '\u{85}', '\u{a0}'];

/// `Parameter.__post_init__` + `Parameter.ref_value`.
fn parameter(p: &Node) -> Option<Option<Vec<(Val, At)>>> {
    if !p.is_map() {
        return None;
    }
    let t = p.get("Type")?.as_str()?.to_string();
    if t.starts_with("AWS::SSM::Parameter::") {
        return Some(Some(Vec::new()));
    }
    let list = t == "CommaDelimitedList" || t.starts_with("List<");
    let one = |n: &Node| -> Option<Val> {
        if list {
            Some(Val::List(list_of(n)?))
        } else if n.is_seq() {
            Some(Val::List(n.items().iter().map(value_text).collect::<Option<_>>()?))
        } else {
            Some(Val::Str(value_text(n)?))
        }
    };
    // the key of `Default`, `MinValue`, `MaxValue` (where a `path_override` error lands), with its value
    let entry = |k: &str| p.entries().iter().find(|(key, v)| key.as_str() == Some(k) && !matches!(py(v), Py::None));
    let values = (|| {
        let mut out = Vec::new();
        if let Some(allowed) = p.get("AllowedValues").filter(|a| !matches!(py(a), Py::None)) {
            // a string (or mapping) is iterated as such: its characters (keys) are the values; `AllowedValues/<i>` has no
            // mark of its own there, so the error falls back to the `AllowedValues` key (pc-207 lo/006261)
            let key = entry("AllowedValues").map(|(k, _)| (k.start, k.end));
            let items: Option<Vec<String>> = match py(allowed) {
                Py::Str(s) if !s.is_empty() => Some(s.chars().map(String::from).collect()),
                _ if allowed.is_map() && !allowed.entries().is_empty() => allowed.entries().iter().map(|(k, _)| k.as_str().map(String::from)).collect(),
                _ => None,
            };
            if let (Some(items), Some(at)) = (items, key) {
                let strip = |x: &str| x.trim_matches(PY_SPACE).to_string();
                return Some(items.iter().map(|x| (if list { Val::List(vec![strip(x)]) } else { Val::Str(x.clone()) }, at)).collect());
            }
            if !allowed.is_seq() {
                return None;
            }
            if !allowed.items().is_empty() {
                // 13/12: a string item carries its own mark, so the error lands on it, quotes included (pc-3116 lo/002687:
                // `InstanceTenancy` enum, JSON 1:79–1:92, YAML 4:30–4:43), so does a mapping or list item (str/dict/list_node,
                // pc-210 lo/009743 `{"Fn::ToJsonString": 1}`); a number or bool item has no mark in cfn-lint's
                // node tree and falls back to the `AllowedValues` key (pc-213 lo/024761: `[true, "dedicated"]` → 1:50–1:65)
                let key = key.unwrap_or_default();
                return allowed.items().iter()
                    .map(|n| Some((one(n)?, if matches!(py(n), Py::Str(_)) || n.is_map() || n.is_seq() { (n.start, n.end) } else { key })))
                    .collect();
            }
        }
        if let Some((k, d)) = entry("Default") {
            out.push((if list { Val::List(list_of(d)?) } else { one(d)? }, (k.start, k.end)));
        }
        for name in ["MinValue", "MaxValue"] {
            if let Some((k, m)) = entry(name) {
                out.push((Val::Str(py_text(m)?), (k.start, k.end)));
            }
        }
        Some(out)
    })();
    Some(values)
}

fn collect_refs(n: &Node, out: &mut HashSet<String>) {
    if n.is_map() {
        for (k, v) in n.entries() {
            if k.as_str() == Some("Ref")
                && let Some(s) = v.as_str()
            {
                out.insert(s.to_string());
            }
            if k.as_str() == Some("Fn::Sub")
                && let Some(s) = v.items().first().unwrap_or(v).as_str()
            {
                out.extend(sub_parameters(s).unwrap_or_default());
            }
            collect_refs(v, out);
        }
    } else if n.is_seq() {
        n.items().iter().for_each(|i| collect_refs(i, out));
    }
}

/// `helpers.get_partition`.
pub fn partition_of(region: &str) -> &'static str {
    partition(region).0
}

/// `helpers._partition_entry`: (`AWS::Partition`, `AWS::URLSuffix`) of a region, `^<prefix>\w+-\d+$`.
pub fn partition(region: &str) -> (&'static str, &'static str) {
    const PARTITIONS: [(&str, &str, &str); 7] = [
        ("us-gov-", "aws-us-gov", "amazonaws.com"),
        ("cn-", "aws-cn", "amazonaws.com.cn"),
        ("us-iso-", "aws-iso", "c2s.ic.gov"),
        ("us-isob-", "aws-iso-b", "sc2s.sgov.gov"),
        ("eu-isoe-", "aws-iso-e", "cloud.adc-e.uk"),
        ("us-isof-", "aws-iso-f", "csp.hci.ic.gov"),
        ("eusc-de-", "aws-eusc", "amazonaws.eu"),
    ];
    for (prefix, p, s) in PARTITIONS {
        if let Some(rest) = region.strip_prefix(prefix)
            && let Some((word, digits)) = rest.split_once('-')
            && !word.is_empty()
            && word.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !digits.is_empty()
            && digits.chars().all(|c| c.is_ascii_digit())
        {
            return (p, s);
        }
    }
    ("aws", "amazonaws.com")
}

/// Read the template once, before the rules walk it (`fn_schema::prepare`).
pub fn prepare(template: &Node) {
    let mut t = Template::default();
    if let Some(ps) = template.get("Parameters").filter(|p| p.is_map()) {
        for (k, v) in ps.entries() {
            if v.is_map() {
                let base = || vec![crate::rules::PathSeg::from("Parameters"), crate::rules::seg_key(k)];
                for (key, value) in v.entries() {
                    let Some(name @ ("Default" | "MinValue" | "MaxValue" | "AllowedValues")) = key.as_str() else { continue };
                    let mut path = base();
                    path.push(name.into());
                    if name != "AllowedValues" {
                        t.value_paths.push(((key.start, key.end), path, py_text(value)));
                    } else {
                        for (i, item) in value.items().iter().enumerate() {
                            let mut path = path.clone();
                            path.push(crate::rules::PathSeg::Num(i.to_string()));
                            // an item without a mark of its own is reported at the `AllowedValues` key
                            let marked = matches!(py(item), Py::Str(_)) || item.is_map() || item.is_seq();
                            t.value_paths.push((if marked { (item.start, item.end) } else { (key.start, key.end) }, path, py_text(item)));
                        }
                    }
                }
            }
            if let (Some(name), Some(values)) = (k.as_str(), parameter(v)) {
                t.parameters.insert(name.to_string(), values);
            }
            if let (Some(name), Some(m)) = (k.as_str(), allowed_raise(v)) {
                t.raising.insert(name.to_string(), m);
            }
        }
    }
    let lang = template.get("Transform").is_some_and(|x| {
        let has = |n: &Node| n.as_str() == Some("AWS::LanguageExtensions");
        if x.is_seq() { x.items().iter().any(has) } else { has(x) }
    });
    t.rules = crate::conditions::rules_built(template);
    let _ = lang;
    t.unsupported = t.rules;
    // the regions being checked: `-r` first, then the template's cfn-lint config, else us-east-1 (as rules_resources)
    let cli = crate::providers::cli_regions();
    t.regions = match template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("regions")) {
        _ if !cli.is_empty() && !cli.iter().any(|r| r == "ALL_REGIONS") => Some(cli),
        _ if !cli.is_empty() => None,
        None => Some(vec!["us-east-1".to_string()]),
        Some(r) if r.is_seq() && !r.items().is_empty() && r.items().iter().all(|x| x.as_str().is_some_and(|s| s.contains('-'))) => {
            Some(r.items().iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        }
        Some(_) => None,
    };
    t.mappings = template.get("Mappings").filter(|m| m.is_map() && !has_key(m, "Fn::Transform")).cloned();
    t.conditions_root = Some(Node {
        kind: crate::load::Kind::Map(template.entries().iter().filter(|(k, _)| k.as_str() == Some("Conditions")).cloned().collect()),
        start: template.start,
        end: template.end,
    });
    t.cdk = template.get("Resources").is_some_and(|r| {
        r.entries().iter().any(|(k, v)| {
            k.as_str() == Some("CDKMetadata")
                || v.get("Type").and_then(Node::as_str) == Some("AWS::CDK::Metadata")
                || v.get("Metadata").is_some_and(|m| m.get("aws:cdk:path").is_some())
        })
    });
    TEMPLATE.with(|c| *c.borrow_mut() = Some(t));
}

/// The template root reduced to its `Conditions` (what `rules_e3019::objects_of` reads), once the template is read.
pub fn conditions_root() -> Option<Node> {
    TEMPLATE.with(|c| c.borrow().as_ref().and_then(|t| t.conditions_root.clone()))
}

fn has_key(n: &Node, key: &str) -> bool {
    if n.is_map() {
        n.entries().iter().any(|(k, v)| k.as_str() == Some(key) || has_key(v, key))
    } else {
        n.items().iter().any(|i| has_key(i, key))
    }
}

/// The names `n` reads: its `Ref`s and the variables of its `Fn::Sub`s (a condition may drop their values).
pub fn refs(n: &Node) -> HashSet<String> {
    let mut out = HashSet::new();
    collect_refs(n, &mut out);
    out
}

/// `Template.is_cdk_template` (SubNotJoin stays quiet there).
pub fn is_cdk() -> bool {
    TEMPLATE.with(|c| c.borrow().as_ref().is_some_and(|t| t.cdk))
}

/// `helpers.AVAILABILITY_ZONES` (1.61.0): each region, then the letters of its zones.
const AZS: &str = "af-south-1=abc;ap-east-1=abc;ap-east-2=abc;ap-northeast-1=abcd;ap-northeast-2=abcd;ap-northeast-3=abc;ap-south-1=abc;ap-south-2=abc;ap-southeast-1=abc;ap-southeast-2=abc;ap-southeast-3=abc;ap-southeast-4=abc;ap-southeast-5=abc;ap-southeast-6=abc;ap-southeast-7=abc;ca-west-1=abc;ca-central-1=abcd;cn-north-1=abc;cn-northwest-1=abc;eu-central-1=abc;eu-central-2=abc;eu-north-1=abc;eu-south-1=abc;eu-south-2=abc;eu-west-1=abc;eu-west-2=abc;eu-west-3=abc;il-central-1=abc;me-south-1=abc;me-central-1=abc;mx-central-1=abc;sa-east-1=abc;us-east-1=abcdef;us-east-2=abc;us-gov-east-1=abc;us-gov-west-1=abc;us-west-1=ac;us-west-2=abcd;us-iso-east-1=abc;us-iso-west-1=abc;us-isob-east-1=abc;us-isob-west-1=abc;us-isof-east-1=abc;us-isof-south-1=abc;eu-isoe-west-1=abc;eusc-de-east-1=abc";

/// One value `Validator.resolve_value` yields, with `is_resolved_from_parameters` of its context.
pub struct Value {
    pub node: Node,
    pub from_parameters: bool,
    /// `value_path`: the parameter key the value comes from (`Default`...), where a `path_override` error lands.
    /// [`CLEARED`] inside this module: a function that sets its own `value_path`, which is no parameter's.
    pub at: Option<At>,
}

const CLEARED: At = (Pos { line: 0, col: 0 }, Pos { line: 0, col: 0 });

fn text(s: String) -> Node {
    Node { kind: Kind::Scalar { value: s, plain: false }, start: Pos::default(), end: Pos::default() }
}

fn seq(items: Vec<Node>) -> Node {
    Node { kind: Kind::Seq(items), start: Pos::default(), end: Pos::default() }
}

/// `Validator.resolve_value(instance)` (each function value is yielded once, `_RESOLVE_MAX_YIELDS`
/// not reached); `None` when part of it is not ported (or would make cfn-lint raise).
pub fn value(n: &Node) -> Option<Vec<Value>> {
    let regions = TEMPLATE.with(|c| c.borrow().as_ref().filter(|t| !t.unsupported).and_then(|t| t.regions.as_ref().map(Vec::len)));
    // with several regions each value is yielded once per region; the same values when nothing reads the region
    let mut values = match regions {
        Some(1) => resolve(n, 0).filter(|v| v.len() <= 512),
        Some(r) if r > 1 && region_free(n) => resolve(n, 0).filter(|v| v.len() * r <= 512),
        Some(r) if r > 1 => regional(n, r),
        _ => None,
    }?;
    values.iter_mut().for_each(|v| v.at = v.at.filter(|a| *a != CLEARED));
    Some(values)
}

/// `resolve_value` of a value that reads the region being checked, with several (`count`) of them. The first function
/// resolved settles the region for the rest of an expression, so it is resolved once per region; the variables of an
/// `Fn::Sub` are each resolved from the start (`_sub_parameter_expansion`), so there every pair of regions is tried.
/// `None` for the mixes of the two that are not ported.
fn regional(n: &Node, count: usize) -> Option<Vec<Value>> {
    if let Some(("Fn::Sub", arg)) = is_function(&Inst::of(n)) {
        let map = arg.items().get(1).filter(|m| m.is_map());
        let one = |v: &Node| { let mut k = (0, false); region_reads(v, &mut k); k.0 <= 1 && !k.1 };
        if !map.is_none_or(|m| m.entries().iter().all(|(_, v)| one(v))) {
            return None;
        }
        // what cfn-lint yields before it stops at 512: a value that does not read the region comes once per region
        let string = if arg.is_seq() { arg.items().first() } else { Some(arg) };
        let mut names = string.and_then(Node::as_str).and_then(sub_parameters)?;
        names.sort();
        names.dedup();
        let given = |k: &String| map.and_then(|m| m.get(k));
        let settled = names.iter().any(|k| given(k).is_none() && k == "AWS::Region");
        let free = names.iter().filter(|k| given(k).is_none() && !k.starts_with("AWS::")).count()
            + map.map_or(0, |m| m.entries().iter().filter(|(_, v)| { let mut k = (0, false); region_reads(v, &mut k); k.0 == 0 && is_function(&Inst::of(v)).is_some() }).count())
            + names.iter().filter(|k| given(k).is_none() && matches!(k.as_str(), "AWS::AccountId" | "AWS::StackName")).count()
            + usize::from(!settled);
        return resolve(n, 0).filter(|v| count.checked_pow(free as u32).and_then(|c| c.checked_mul(v.len().max(1))).is_some_and(|c| c <= 512));
    }
    let mut reads = (0, false);
    region_reads(n, &mut reads);
    if reads.0 > 1 && reads.1 {
        return None;
    }
    let regions = TEMPLATE.with(|c| c.borrow().as_ref()?.regions.clone())?;
    let set = |r: Vec<String>| TEMPLATE.with(|c| if let Some(t) = c.borrow_mut().as_mut() { t.regions = Some(r) });
    let values: Vec<Option<Vec<Value>>> = regions.iter().map(|r| { set(vec![r.clone()]); resolve(n, 0) }).collect();
    set(regions);
    let values: Vec<Value> = values.into_iter().collect::<Option<Vec<_>>>()?.into_iter().flatten().collect();
    (values.len() * count <= 512).then_some(values)
}

/// How many places in `n` read the region, and whether one of them leaves it open for what follows (the variables of an
/// `Fn::Sub`, `Fn::GetAZs: ""`).
fn region_reads(n: &Node, found: &mut (usize, bool)) {
    let regional = |s: &str| matches!(s, "AWS::Region" | "AWS::Partition" | "AWS::URLSuffix" | "AWS::StackId" | "AWS::NotificationARNs");
    match is_function(&Inst::of(n)) {
        Some(("Ref", a)) => found.0 += usize::from(a.as_str().is_some_and(regional)),
        Some(("Fn::GetAZs", a)) if a.as_str() == Some("") => *found = (found.0 + 1, true),
        Some(("Fn::Sub", a)) => {
            let s = if a.is_seq() { a.items().first() } else { Some(a) };
            let k = s.and_then(Node::as_str).and_then(sub_parameters).map_or(2, |v| v.iter().filter(|v| regional(v)).count());
            *found = (found.0 + k, found.1 || k > 0);
            let before = found.0;
            a.items().iter().skip(1).for_each(|m| m.entries().iter().for_each(|(_, v)| region_reads(v, found)));
            found.1 |= found.0 > before;
        }
        _ => {
            n.entries().iter().for_each(|(_, v)| region_reads(v, found));
            n.items().iter().for_each(|v| region_reads(v, found));
        }
    }
}

/// Whether a resolved value of `n` can differ from one region checked to another.
pub fn reads_region(n: &Node) -> bool {
    let mut found = (0, false);
    region_reads(n, &mut found);
    found.0 > 0 && TEMPLATE.with(|c| c.borrow().as_ref().is_none_or(|t| t.regions.as_ref().is_none_or(|r| r.len() > 1)))
}

/// Whether `n` resolves the same in every region: only `Fn::Sub` and `Ref` to template parameters.
fn region_free(n: &Node) -> bool {
    match is_function(&Inst::of(n)) {
        Some(("Ref", a)) => a.as_str().is_some_and(|s| !s.starts_with("AWS::")),
        Some(("Fn::Sub", a)) => {
            let s = if a.is_seq() { a.items().first() } else { Some(a) };
            s.and_then(Node::as_str).and_then(sub_parameters).is_some_and(|ps| ps.iter().all(|p| !p.starts_with("AWS::")))
                && (!a.is_seq() || a.items().iter().skip(1).all(|m| m.entries().iter().all(|(_, v)| region_free(v))))
        }
        Some(_) => false,
        None => match &n.kind {
            Kind::Map(m) => m.iter().all(|(_, v)| region_free(v)),
            Kind::Seq(xs) => xs.iter().all(region_free),
            _ => true,
        },
    }
}

fn zones(region: &str) -> Option<Node> {
    let letters = AZS.split(';').find_map(|e| e.strip_prefix(region).and_then(|x| x.strip_prefix('=')))?;
    Some(seq(letters.chars().map(|c| text(format!("{region}{c}"))).collect()))
}

/// The parameters of several values read twice in `n`, each with its number of values: one has one value at a time
/// (`ref_values`).
fn tied(n: &Node) -> Vec<(String, usize)> {
    /// How often each text is read in `n`, and how many strings cannot be told.
    fn reads(n: &Node, found: &mut HashMap<String, usize>, unknown: &mut usize) {
        match &n.kind {
            Kind::Map(m) => m.iter().for_each(|(_, v)| reads(v, found, unknown)),
            Kind::Seq(s) => s.iter().for_each(|v| reads(v, found, unknown)),
            Kind::Scalar { .. } => {
                let Some(s) = n.as_str() else { return };
                let mut names = HashSet::from([s.to_string()]);
                match sub_parameters(s) {
                    Some(v) => names.extend(v),
                    None => *unknown += 1,
                }
                names.into_iter().for_each(|name| *found.entry(name).or_default() += 1);
            }
        }
    }
    let (mut read, mut unknown) = (HashMap::new(), 0);
    reads(n, &mut read, &mut unknown);
    let mut found: Vec<(String, usize)> = TEMPLATE.with(|c| c.borrow().as_ref().map_or_else(Vec::new, |t| {
        t.parameters.iter().map(|(name, values)| (name, values.as_ref().map_or(usize::MAX, Vec::len))).filter(|(name, values)| *values > 1 && read.get(*name).copied().unwrap_or(0) + unknown > 1).map(|(name, n)| (name.clone(), n)).collect()
    }));
    found.sort();
    found
}

/// The conditions of the `Fn::If`s in `n`.
fn if_names<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    if let Some(("Fn::If", a)) = is_function(&Inst::of(n)) {
        out.extend(a.items().first());
    }
    // an index written out picks one item, the others are not read
    if let [(k, v)] = n.entries()
        && k.as_str() == Some("Fn::Select")
        && let [index, list] = v.items()
        && let Some(Some(index)) = py_int(index)
        && list.is_seq()
    {
        usize::try_from(index).ok().and_then(|i| list.items().get(i)).into_iter().for_each(|v| if_names(v, out));
        return;
    }
    n.entries().iter().for_each(|(_, v)| if_names(v, out));
    n.items().iter().for_each(|v| if_names(v, out));
}

/// Whether the values of `n` are followed here past its `Fn::If`s: at most one, whose condition reads no parameter of `n`
/// (`Conditions.satisfiable(status, ref_values)`), and no condition pinned around it.
pub fn ifs_followed(n: &Node, names: &HashSet<String>, pinned: bool) -> bool {
    let mut ifs = Vec::new();
    if_names(n, &mut ifs);
    match ifs.as_slice() {
        [] => true,
        [c] if !pinned => c.as_str().is_some_and(|c| crate::rules_resources::condition_refs(c).is_none_or(|refs| !refs.iter().any(|r| names.contains(r) && !r.starts_with("AWS::")))),
        _ => false,
    }
}

/// Whether `Fn::If` yields the values of a branch: `Conditions.evolve` accepts the pin and `satisfiable` the region.
fn branch_kept(name: &str, holds: bool) -> Option<bool> {
    use crate::rules_resources as R;
    if !R::conditions()?.iter().any(|c| c == name) {
        return Some(true);
    }
    // a condition the template's solver could not build raises `UnknownSatisfisfaction`: nothing is yielded
    if !crate::conditions::built(name)? || !R::satisfiable(&[(name.to_string(), holds)])? {
        return Some(false);
    }
    if !R::condition_refs(name)?.iter().any(|r| r.starts_with("AWS::")) {
        return Some(true);
    }
    let region = TEMPLATE.with(|c| c.borrow().as_ref()?.regions.as_ref()?.first().cloned())?;
    R::region_pin(name, holds, &region)
}

/// Python's `int(x)` of a `Fn::Select` index: `Some(None)` for the `ValueError`/`TypeError` it skips, `None` when
/// unsure.
fn py_int(n: &Node) -> Option<Option<i128>> {
    Some(match py(n) {
        Py::Int(i) => Some(i),
        Py::Bool(b) => Some(i128::from(b)),
        Py::Float(f) if f.is_finite() && f.abs() < 1e30 => Some(f.trunc() as i128),
        Py::Float(_) | Py::BigInt(_) => return None,
        Py::Str(s) => {
            let t = s.trim_matches(PY_SPACE);
            let d = t.strip_prefix(['+', '-']).unwrap_or(t);
            if !d.is_empty() && d.len() < 30 && d.bytes().all(|b| b.is_ascii_digit()) {
                t.parse::<i128>().ok()
            } else if d.chars().all(|c| c.is_ascii() && c != '_') {
                None
            } else {
                return None;
            }
        }
        _ => None,
    })
}

fn resolve(n: &Node, depth: usize) -> Option<Vec<Value>> {
    if depth == 0 {
        STEPS.with(|s| s.set(0));
    }
    let Some((name, arg)) = is_function(&Inst::of(n)) else { return Some(vec![Value { node: n.clone(), from_parameters: false, at: None }]) };
    // functions inside functions multiply: a value that takes more work than this is left silent
    let steps = STEPS.with(|s| { s.set(s.get() + 1); s.get() });
    if depth > 16 || steps > MOST_STEPS {
        return None;
    }
    let found = resolve_function(n, name, arg, depth)?;
    STEPS.with(|s| s.set(s.get() + found.len()));
    Some(found)
}

fn resolve_function(n: &Node, name: &str, arg: &Node, depth: usize) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    let two = arg.is_seq() && arg.items().len() == 2;
    let tied = if two && matches!(name, "Fn::Select" | "Fn::Join") { tied(arg) } else { Vec::new() };
    if !tied.is_empty() {
        // every combination is resolved on its own; cfn-lint stops at 512 values
        let all = tied.iter().try_fold(1usize, |all, (_, n)| all.checked_mul(*n)).filter(|all| *all <= 512)?;
        let set = |name: &String, v: Vec<(Val, At)>| TEMPLATE.with(|c| c.borrow_mut().as_mut().and_then(|t| t.parameters.insert(name.clone(), Some(v))));
        let values: Vec<Vec<(Val, At)>> = TEMPLATE.with(|c| tied.iter().map(|(name, _)| c.borrow().as_ref()?.parameters.get(name)?.clone()).collect::<Option<_>>())?;
        let found: Option<Vec<Vec<Value>>> = (0..all).map(|mut i| {
            // the first name changes slowest
            for ((name, _), values) in tied.iter().zip(&values).rev() {
                set(name, vec![values[i % values.len()].clone()]);
                i /= values.len();
            }
            resolve(n, depth + 1)
        }).collect();
        tied.iter().zip(values).for_each(|((name, _), values)| { set(name, values); });
        return Some(found?.into_iter().flatten().collect());
    }
    match name {
        "Ref" => {
            let r = ref_value(arg.as_str().filter(|_| matches!(py(arg), Py::Str(_)))?)?;
            for (i, v) in r.values.into_iter().enumerate() {
                let at = r.at.get(i).copied().filter(|a| a.0 != Pos::default());
                let node = match v {
                    Val::Str(s) => text(s),
                    Val::List(xs) => seq(xs.into_iter().map(text).collect()),
                };
                out.push(Value { node, from_parameters: r.from_parameters, at });
            }
        }
        // `json.dumps(value, separators=(",", ":"))` of a literal, functions inside it as written; an empty one fails
        // the function's own schema (E1031), and one that is itself a function is left silent
        "Fn::ToJsonString" => {
            if is_function(&Inst::of(arg)).is_some() || arg.entries().is_empty() && arg.items().is_empty() {
                return None;
            }
            out.push(Value { node: text(crate::transform::json_compact(arg)), from_parameters: false, at: None });
        }
        "Fn::Base64" | "Fn::Cidr" | "Fn::ForEach" | "Fn::GetAtt" | "Fn::GetStackOutput" | "Fn::ImportValue" => {}
        "Fn::GetAZs" => {
            if !arg.is_map() && !matches!(py(arg), Py::Str(_)) {
                return Some(out);
            }
            for v in resolve(arg, depth + 1)? {
                let Py::Str(s) = py(&v.node) else { continue };
                let node = if s.is_empty() {
                    let region = TEMPLATE.with(|c| c.borrow().as_ref()?.regions.as_ref()?.first().cloned())?;
                    zones(&region)?
                } else if let Some(z) = zones(&s) {
                    z
                } else {
                    continue;
                };
                out.push(Value { node, from_parameters: v.from_parameters, at: v.at });
            }
        }
        // `_resolve_fn` resolves the argument first: a function there is not ported
        "Fn::Select" | "Fn::Split" | "Fn::Join" if arg.is_map() => return None,
        "Fn::Select" | "Fn::Split" | "Fn::Join" if !two => {}
        // each branch under its condition, whose `value_path` is the branch's index
        "Fn::If" if arg.is_seq() && arg.items().len() == 3 => {
            let Py::Str(name) = py(&arg.items()[0]) else { return None };
            for (i, holds) in [(1, true), (2, false)] {
                if branch_kept(&name, holds)? {
                    out.extend(resolve(&arg.items()[i], depth + 1)?.into_iter().map(|v| Value { at: Some(CLEARED), ..v }));
                }
            }
        }
        "Fn::Select" => {
            for i in resolve(&arg.items()[0], depth + 1)? {
                let Some(index) = py_int(&i.node)? else { continue };
                if index < 0 {
                    continue;
                }
                for list in resolve(&arg.items()[1], depth + 1)? {
                    if !list.node.is_seq() || list.node.items().len() as i128 <= index {
                        continue;
                    }
                    for x in resolve(&list.node.items()[index as usize], depth + 1)? {
                        out.push(Value { node: x.node, from_parameters: x.from_parameters || list.from_parameters || i.from_parameters, at: x.at.or(list.at).or(i.at) });
                    }
                }
            }
        }
        "Fn::Split" => {
            for d in resolve(&arg.items()[0], depth + 1)? {
                for src in resolve(&arg.items()[1], depth + 1)? {
                    let (Py::Str(d), Py::Str(s)) = (py(&d.node), py(&src.node)) else { return None };
                    if d.is_empty() {
                        return None;
                    }
                    out.push(Value { node: seq(s.split(d.as_ref()).map(|x| text(x.to_string())).collect()), from_parameters: src.from_parameters, at: src.at });
                }
            }
        }
        "Fn::Join" => {
            for d in resolve(&arg.items()[0], depth + 1)? {
                let Py::Str(delimiter) = py(&d.node) else { return None };
                for list in resolve(&arg.items()[1], depth + 1)? {
                    if !list.node.is_seq() || list.node.items().is_empty() {
                        continue;
                    }
                    // `_join_expansion`: every combination of the items' values, in order
                    let mut combos: Vec<(String, bool)> = vec![(String::new(), list.from_parameters || d.from_parameters)];
                    for (at, item) in list.node.items().iter().enumerate() {
                        let mut values = Vec::new();
                        for v in resolve(item, depth + 1)? {
                            let s = match py(&v.node) {
                                Py::Str(s) => s.into_owned(),
                                p @ (Py::Int(_) | Py::Bool(_) | Py::Float(_)) => p.str(),
                                _ => return None,
                            };
                            values.push((s, v.from_parameters));
                        }
                        if combos.len() * values.len() > 512 {
                            return None;
                        }
                        let between = if at == 0 { "" } else { delimiter.as_ref() };
                        if let [(s, from)] = &values[..] {
                            // one value: added in place, a list can have hundreds of items
                            for (c, f) in &mut combos {
                                c.push_str(between);
                                c.push_str(s);
                                *f |= *from;
                            }
                            continue;
                        }
                        combos = combos.iter().flat_map(|(c, f)| values.iter().map(move |(s, from)| (format!("{c}{between}{s}"), *f || *from))).collect();
                    }
                    out.extend(combos.into_iter().map(|(c, f)| Value { node: text(c), from_parameters: f, at: Some(CLEARED) }));
                }
            }
        }
        "Fn::FindInMap" => {
            // only three plain keys that are all there; a default value, a function or a missing key: not ported
            let items = arg.items();
            if let [map, key, last] = items
                && let Some(("Ref", name)) = is_function(&Inst::of(key))
            {
                return find_in_map_ref(map, name, last);
            }
            if !arg.is_seq() || items.len() != 3 || items.iter().any(|i| !matches!(py(i), Py::Str(_))) {
                return None;
            }
            let found = TEMPLATE.with(|c| -> Option<Node> {
                let c = c.borrow();
                let mut at = c.as_ref()?.mappings.as_ref()?;
                for key in items {
                    at = at.entries().iter().find(|(k, _)| matches!(py(k), Py::Str(_)) && k.as_str() == key.as_str()).map(|(_, v)| v)?;
                }
                Some(at.clone())
            })?;
            if found.is_map() {
                return None;
            }
            out.push(Value { node: found, from_parameters: false, at: Some(CLEARED) });
        }
        "Fn::Sub" => return sub(arg, depth),
        _ => return None,
    }
    Some(out)
}

/// `Fn::FindInMap: [map, {"Ref": name}, key]`: under `AWS::Region`, the value of every top-level key that is a region;
/// under a parameter, the value of each of its values that is a key. `None` (silent) when nothing is found: E1011 and
/// the resolution errors of W1034 are not ported.
fn find_in_map_ref(map: &Node, name: &Node, last: &Node) -> Option<Vec<Value>> {
    let (Py::Str(map), Py::Str(last)) = (py(map), py(last)) else { return None };
    let name = name.as_str()?;
    let keys: Option<Vec<String>> = match name {
        "AWS::Region" => None,
        _ if name.starts_with("AWS::") => return None,
        _ => Some(ref_value(name).filter(|r| r.from_parameters)?.values.into_iter().map(|v| match v { Val::Str(s) => Some(s), Val::List(_) => None }).collect::<Option<_>>()?),
    };
    let from_parameters = keys.is_some();
    let of = |n: &Node, key: &str| n.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(_)) && k.as_str() == Some(key)).map(|(_, v)| v.clone());
    TEMPLATE.with(|c| {
        let c = c.borrow();
        let table = of(c.as_ref()?.mappings.as_ref()?, &map)?;
        let keys = match keys {
            Some(k) => k,
            None => table.entries().iter().filter_map(|(k, _)| k.as_str()).filter(|k| crate::fn_schema::all_regions().iter().any(|r| r == k)).map(str::to_string).collect(),
        };
        let found: Vec<Node> = keys.iter().filter_map(|k| of(&table, k)).filter_map(|t| of(&t, &last)).collect();
        if found.is_empty() || found.iter().any(Node::is_map) {
            return None;
        }
        Some(found.into_iter().map(|node| Value { node, from_parameters, at: Some(CLEARED) }).collect())
    })
}

/// Python's `str.isspace` for the characters `re`'s `\s` and `str.strip` agree on; other Unicode spaces are not ported.
fn py_ws(c: char) -> bool {
    PY_SPACE.contains(&c)
}

/// `REGEX_SUB_PARAMETERS.findall` (`\${\s*([^!\s].*?)\s*}`); `None` for Unicode spaces not ported.
pub fn sub_parameters(s: &str) -> Option<Vec<String>> {
    if s.chars().any(|c| c.is_whitespace() && !py_ws(c)) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(k) = s[i..].find("${") {
        let start = i + k + 2;
        let after = s[start..].trim_start_matches(py_ws);
        let c0 = after.chars().next();
        let mut matched = None;
        if let Some(c) = c0.filter(|c| *c != '!') {
            let body = &after[c.len_utf8()..];
            // `.*?` grows one character at a time (not past a line break) until `\s*}` follows
            let mut p = 0;
            loop {
                if body[p..].trim_start_matches(py_ws).starts_with('}') {
                    let end = body.len() - body[p..].trim_start_matches(py_ws).len() + 1;
                    matched = Some((after[..c.len_utf8() + p].to_string(), s.len() - body.len() + end));
                    break;
                }
                match body[p..].chars().next() {
                    Some(ch) if ch != '\n' => p += ch.len_utf8(),
                    _ => break,
                }
            }
        }
        match matched {
            Some((name, end)) => {
                out.push(name);
                i = end;
            }
            None => i = i + k + 1,
        }
    }
    Some(out)
}

/// `_sub_string`: `re.sub(r"(\${([^!].*?)})", ...)` with each variable's value (`str` of a scalar); `Ok(None)` when
/// `_replace` raises (nothing is yielded), `Err` when not ported.
fn sub_string(s: &str, values: &HashMap<&str, Option<String>>) -> Result<Option<String>, ()> {
    let mut out = String::new();
    let mut i = 0;
    while let Some(k) = s[i..].find("${") {
        let at = i + k;
        let rest = &s[at + 2..];
        let found = rest.chars().next().filter(|c| *c != '!').and_then(|c| {
            let tail = &rest[c.len_utf8()..];
            let line = tail.split('\n').next().unwrap_or("");
            line.find('}').map(|j| (&rest[..c.len_utf8() + j], at + 2 + c.len_utf8() + j + 1))
        });
        let Some((group, end)) = found else {
            out.push_str(&s[i..at + 1]);
            i = at + 1;
            continue;
        };
        out.push_str(&s[i..at]);
        match values.get(group.trim_matches(py_ws)) {
            Some(Some(v)) => out.push_str(v),
            Some(None) => return Ok(None),
            None => return Err(()),
        }
        i = end;
    }
    out.push_str(&s[i..]);
    Ok(Some(out))
}

/// `_resolvers_cfn.sub`: every combination of the variables' values (`_sub_parameter_expansion`, the first variable
/// outermost), each substituted into the string. The context it yields keeps `is_resolved_from_parameters` False.
fn sub(arg: &Node, depth: usize) -> Option<Vec<Value>> {
    if arg.is_map() {
        return if is_function(&Inst::of(arg)).is_some() { None } else { Some(Vec::new()) };
    }
    let (string, map) = match &arg.kind {
        Kind::Seq(items) if items.len() == 2 => (&items[0], Some(&items[1])),
        Kind::Seq(_) => return Some(Vec::new()),
        _ => (arg, None),
    };
    let Py::Str(string) = py(string) else { return if arg.is_seq() { Some(Vec::new()) } else { None } };
    let mut vars: Vec<(String, Option<&Node>)> = Vec::new();
    if let Some(m) = map {
        if !m.is_map() {
            return Some(Vec::new());
        }
        for (k, v) in m.entries() {
            let Py::Str(k) = py(k) else { return None };
            if vars.iter().any(|(n, _)| *n == k) {
                return None;
            }
            vars.push((k.into_owned(), Some(v)));
        }
    }
    for p in sub_parameters(&string)? {
        if !vars.iter().any(|(n, _)| *n == p) {
            vars.push((p, None));
        }
    }
    // each variable's values: a scalar's `str`, `None` for what `_replace` rejects (a list, a map, null)
    let mut options: Vec<Vec<Option<String>>> = Vec::new();
    for (name, node) in &vars {
        let values = match node {
            Some(n) => resolve(n, depth + 1)?,
            None if name.contains('.') => Vec::new(),
            None => {
                let r = ref_value(name)?;
                r.values.into_iter().map(|v| Value { node: match v { Val::Str(s) => text(s), Val::List(xs) => seq(xs.into_iter().map(text).collect()) }, from_parameters: false, at: None }).collect()
            }
        };
        options.push(values.iter().map(|v| match py(&v.node) {
            Py::Str(s) => Some(s.into_owned()),
            p @ (Py::Int(_) | Py::Bool(_) | Py::Float(_)) => Some(p.str()),
            _ => None,
        }).collect());
    }
    options.iter().map(Vec::len).try_fold(1usize, |a, n| a.checked_mul(n).filter(|x| *x <= 512))?;
    let mut combos: Vec<Vec<&Option<String>>> = vec![Vec::new()];
    for o in &options {
        combos = combos.into_iter().flat_map(|c| o.iter().map(move |x| { let mut c = c.clone(); c.push(x); c })).collect();
    }
    let mut out = Vec::new();
    for c in combos {
        let values: HashMap<&str, Option<String>> = vars.iter().zip(c).map(|((n, _), v)| (n.as_str(), v.clone())).collect();
        if let Some(s) = sub_string(&string, &values).ok()? {
            out.push(Value { node: text(s), from_parameters: false, at: None });
        }
    }
    Some(out)
}

/// `Context.ref_value(name)` as `ref` resolves it; `None` when it is not ported here.
pub fn ref_value(name: &str) -> Option<Resolved> {
    if name.starts_with("AWS::") {
        let supported = TEMPLATE.with(|c| c.borrow().as_ref().is_some_and(|t| !t.unsupported));
        return supported.then(|| pseudo_value(name)).flatten();
    }
    TEMPLATE.with(|c| {
        let c = c.borrow();
        let t = c.as_ref()?;
        if t.unsupported {
            return None;
        }
        param_of(t, name)
    })
}

/// `Context.ref_value` of a pseudo parameter: `_get_pseudo_value`, else `_get_pseudo_value_by_region` once per region
/// being checked (the region is fixed from then on). Needs only the regions, so it also answers under
/// `AWS::LanguageExtensions` (`_resolve_getatt`).
pub fn pseudo_value(name: &str) -> Option<Resolved> {
    let one = |v: &str| Some(Resolved { values: vec![Val::Str(v.into())], from_parameters: false, at: Vec::new() });
    match name {
        "AWS::AccountId" => one("123456789012"),
        "AWS::StackName" => one("teststack"),
        "AWS::NoValue" => Some(Resolved { values: Vec::new(), from_parameters: false, at: Vec::new() }),
        "AWS::Region" | "AWS::Partition" | "AWS::URLSuffix" | "AWS::StackId" | "AWS::NotificationARNs" => TEMPLATE.with(|c| {
            let c = c.borrow();
            let values = c.as_ref()?.regions.as_ref()?.iter().take(512).map(|r| {
                let (p, suffix) = partition(r);
                match name {
                    "AWS::Region" => Val::Str(r.clone()),
                    "AWS::Partition" => Val::Str(p.into()),
                    "AWS::URLSuffix" => Val::Str(suffix.into()),
                    "AWS::StackId" => Val::Str(format!("arn:{p}:cloudformation:{r}:123456789012:stack/teststack/51af3dc0-da77-11e4-872e-1234567db123")),
                    _ => Val::List(vec![format!("arn:{p}:sns:{r}:123456789012:notification")]),
                }
            });
            Some(Resolved { values: values.collect(), from_parameters: false, at: Vec::new() })
        }),
        _ => None,
    }
}

fn param_of(t: &Template, name: &str) -> Option<Resolved> {
    let mut values = t.parameters.get(name)?.clone()?;
    // `resolve_value` yields each value once per region and stops after `_RESOLVE_MAX_YIELDS` (512):
    // value `i` is reached when `i * regions < 512`
    values.truncate(511 / t.regions.as_ref()?.len().max(1) + 1);
    let (values, at) = values.into_iter().unzip();
    Some(Resolved { values, from_parameters: true, at })
}

/// The `TypeError` of `Parameter.ref_value` for a parameter of a non-list type whose `AllowedValues` is a truthy
/// number or bool (a falsy one falls back to `Default`).
fn allowed_raise(p: &Node) -> Option<String> {
    let t = p.get("Type")?.as_str()?;
    if t.starts_with("AWS::SSM::Parameter::") || t == "CommaDelimitedList" || t.starts_with("List<") {
        return None;
    }
    let ty = match py(p.get("AllowedValues")?) {
        Py::Bool(true) => "bool",
        Py::Int(i) if i != 0 => "int",
        Py::BigInt(_) => "int",
        Py::Float(f) if f != 0.0 => "float",
        _ => return None,
    };
    Some(format!("'{ty}' object is not iterable"))
}

/// The exception resolving `Ref <name>` raises (see [`allowed_raise`]).
pub fn ref_raise(name: &str) -> Option<String> {
    TEMPLATE.with(|c| c.borrow().as_ref().filter(|t| !t.unsupported).and_then(|t| t.raising.get(name).cloned()))
}

/// `ref_value` of a template parameter, also in an `AWS::LanguageExtensions` template (not with `Rules`).
pub fn parameter_ref(name: &str) -> Option<Resolved> {
    TEMPLATE.with(|c| c.borrow().as_ref().filter(|t| !t.rules && !name.starts_with("AWS::")).and_then(|t| param_of(t, name)))
}

/// The json path of the parameter value reported at `at` (W2030, W2031, W2034, W1030 move errors there); `None`
/// when no value is reported there. Number items of `AllowedValues` share its key: `value`, the value as `str()`
/// gives it, tells them apart.
pub fn value_path(at: At, value: Option<&str>) -> Option<Vec<crate::rules::PathSeg>> {
    TEMPLATE.with(|c| {
        let c = c.borrow();
        let all: Vec<_> = c.as_ref()?.value_paths.iter().filter(|(a, _, _)| *a == at).collect();
        if let [(_, path, _)] = all.as_slice() {
            return Some(path.clone());
        }
        // equal items: cfn-lint reports the first
        all.into_iter().find(|(_, _, v)| value.is_some() && v.as_deref() == value).map(|(_, path, _)| path.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_values() {
        let t = crate::load::load(
            "Parameters:\n  A: {Type: String, AllowedValues: [x, 1, true]}\n  B: {Type: CommaDelimitedList, Default: ' a, b '}\n  C: {Type: Number, Default: 5, MinValue: 1.5}\n  D: {Type: 'AWS::SSM::Parameter::Value<String>', Default: /x}\n  E: {Type: String, AllowedValues: x}\n",
        )
        .ok()
        .flatten()
        .unwrap();
        prepare(&t);
        let v = |n| ref_value(n).map(|r| r.values);
        assert_eq!(v("A"), Some(vec![Val::Str("x".into()), Val::Str("1".into()), Val::Str("true".into())]));
        assert_eq!(v("B"), Some(vec![Val::List(vec!["a".into(), "b".into()])]));
        assert_eq!(v("C"), Some(vec![Val::Str("5".into()), Val::Str("1.5".into())]));
        assert_eq!(v("D"), Some(vec![]));
        assert_eq!(v("E"), Some(vec![Val::Str("x".into())]));
        assert_eq!(v("AWS::Region"), Some(vec![Val::Str("us-east-1".into())]));
        assert_eq!(partition("cn-north-1"), ("aws-cn", "amazonaws.com.cn"));
        assert_eq!(partition("us-isob-east-1"), ("aws-iso-b", "sc2s.sgov.gov"));
        assert_eq!(v("AWS::AccountId"), Some(vec![Val::Str("123456789012".into())]));
        // 14 regions: only values 0..=36 are reached before `_RESOLVE_MAX_YIELDS` (mut2/lo/001528.json)
        let many: String = (0..60).map(|i| format!("v{i}, ")).collect();
        let regions: String = (0..14).map(|i| format!("r-{i}, ")).collect();
        let t = crate::load::load(&format!("Metadata: {{cfn-lint: {{config: {{regions: [{regions}]}}}}}}\nParameters:\n  A: {{Type: String, AllowedValues: [{many}]}}\n")).ok().flatten().unwrap();
        prepare(&t);
        assert_eq!(v("A").map(|x| x.len()), Some(37));
        // `resolve_value` of the other functions, one region
        let t = crate::load::load("Parameters:\n  P: {Type: String, Default: 'a|b'}\nMappings:\n  M: {k: {x: [1, 2]}}\n").ok().flatten().unwrap();
        prepare(&t);
        let r = |y: &str| value(&crate::load::load(y).ok().flatten().unwrap()).map(|v| v.iter().map(|x| py(&x.node).repr()).collect::<Vec<_>>());
        assert_eq!(r("{Fn::Select: ['1', [a, {Ref: AWS::Region}]]}"), Some(vec!["'us-east-1'".to_string()]));
        assert_eq!(r("{Fn::Select: [x, [a]]}"), Some(vec![]));
        assert_eq!(r("{Fn::Split: ['|', {Ref: P}]}"), Some(vec!["['a', 'b']".to_string()]));
        assert_eq!(r("{Fn::Join: ['-', [1, true, {Ref: AWS::AccountId}]]}"), Some(vec!["'1-True-123456789012'".to_string()]));
        assert_eq!(r("{Fn::Join: ['', [a, {Fn::GetAtt: [X, Y]}]]}"), Some(vec![]));
        assert_eq!(r("{Fn::FindInMap: [M, k, x]}"), Some(vec!["[1, 2]".to_string()]));
        assert_eq!(r("{Fn::FindInMap: [M, k, missing]}"), None);
        assert_eq!(r("{Fn::GetAZs: ''}").map(|v| v[0].starts_with("['us-east-1a'")), Some(true));
        assert_eq!(r("{Fn::Sub: x}"), Some(vec!["'x'".to_string()]));
        assert_eq!(r("{Fn::Sub: '${AWS::Region}-${P}-${!Lit}'}"), Some(vec!["'us-east-1-a|b-${!Lit}'".to_string()]));
        assert_eq!(r("{Fn::Sub: ['${A}${ B }', {A: 1, B: true}]}"), Some(vec!["'1True'".to_string()]));
        assert_eq!(r("{Fn::Sub: ['${A}', {A: [1]}]}"), Some(vec![]));
        assert_eq!(r("{Fn::Sub: '${R.Arn}'}"), Some(vec![]));
        assert_eq!(sub_parameters("${ a b }x${!c}${d\n}${}}"), Some(vec!["a b".to_string(), "d".to_string(), "}".to_string()]));
    }
}
