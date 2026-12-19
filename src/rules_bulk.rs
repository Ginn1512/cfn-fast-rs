//! cfn-lint's schema-only rules, ported as DATA: every `CfnLintJsonSchema` / `CfnLintJsonSchemaRegional` subclass that
//! changes nothing but its id, keywords, schema, `all_matches`, `rule_set` (and a `message` that is a constant,
//! `err.message` or `err.message` plus a suffix) runs through one generic runner. `scripts/dump_schema_rules.py` reads
//! them out of the installed cfn-lint 1.61.0 into `data/schema-rules.bin` (MIT-0, LZMA like providers.bin).
//!
//! Which of them are reported is data too: `data/schema-rules-gate.tsv` (`scripts/gate_rules.py` writes it) lists the
//! rules proven exact on every yardstick (`on`); the others run only with `CFNRS_UNPROVEN`.
use crate::load::{Kind, Node};
use crate::rules_schema::{SchemaRule, Setup, best_match, clean};
use crate::schema::{Ctx, Inst, Json, Py, Seg, VError, Validator, parse_json, py};
use std::cell::RefCell;
use std::sync::OnceLock;

static PACK: &[u8] = include_bytes!("../data/schema-rules.bin");
static GATE: &str = include_str!("../data/schema-rules-gate.tsv");

/// How the best error's message is written when only it is kept (cfn-lint's `message` of the rule).
enum Msg {
    Short,
    Err,
    Const(String),
    Suffix(String),
    /// A `message` that fills a template: the first case whose validators hold the error's (`*` any, `None` none).
    Tpl(Vec<(Vec<Option<String>>, Vec<Part>)>),
}

/// A piece of a message template: text, or a value printed with Python's `repr()` (`true`) or `str()`.
enum Part {
    Lit(String),
    Val(Src, bool),
}

/// Where a template value comes from (`instance.get(key, default)`, `instance`, `err.instance`, `err.message`,
/// `err.path[0]`).
enum Src {
    Get(String, Option<String>),
    Instance,
    ErrInstance,
    ErrMessage,
    ErrPath0,
    ErrPathLast,
}

fn template_parts(parts: &[Json]) -> Vec<Part> {
    parts.iter().map(part).collect()
}

fn part(p: &Json) -> Part {
    match p.as_str() {
        Some(s) => Part::Lit(s.to_string()),
        None => {
            let src = match p.get("v").and_then(Json::as_str).unwrap_or_default() {
                "get" => Src::Get(p.get("k").and_then(Json::as_str).unwrap_or_default().to_string(), p.get("d").and_then(Json::as_str).map(str::to_string)),
                "instance" => Src::Instance,
                "err.instance" => Src::ErrInstance,
                "err.message" => Src::ErrMessage,
                "err.path[-1]" => Src::ErrPathLast,
                _ => Src::ErrPath0,
            };
            Part::Val(src, p.get("c").and_then(Json::as_str) == Some("r"))
        }
    }
}

fn template(cases: &[Json]) -> Msg {
    Msg::Tpl(
        cases
            .iter()
            .map(|c| {
                let sel = c.items().first().map(Json::items).unwrap_or_default().iter().map(|s| s.as_str().map(str::to_string)).collect();
                (sel, template_parts(c.items().get(1).map(Json::items).unwrap_or_default()))
            })
            .collect(),
    )
}

/// The instance an error points at (`err.instance`): its path followed from the rule's instance.
pub(crate) fn err_instance<'t>(inst: Inst<'t>, path: &std::collections::VecDeque<Seg<'t>>) -> Py<'t> {
    let mut cur = inst;
    for seg in path {
        let node = match seg {
            Seg::Key(kv) => Some(&kv.1),
            Seg::Index(i) => cur.items().get(*i).copied(),
        };
        match node {
            Some(n) => cur = Inst { node: n, ..cur },
            None => return Py::None,
        }
    }
    cur.py()
}

fn fill<'t>(cases: &[(Vec<Option<String>>, Vec<Part>)], inst: Inst<'t>, e: &VError<'t>) -> Option<String> {
    let Some((_, parts)) = cases.iter().find(|(sel, _)| sel.iter().any(|s| s.as_deref() == Some("*") || s.as_deref() == e.keyword.as_deref())) else { return Some(e.message.clone()) };
    render(parts, inst, e)
}

/// `instance.get(...)` in a rule's `message` raised (the instance is not a mapping): the `cfnLint` keyword reports
/// the exception instead. An instance resolved from a function (`ctx.path` ends at a mapping, the instance is not
/// one) is a Python `str` or `list`; one from the template keeps its loader class (pc_70: `Properties: {Ref: AWS::Region}`).
pub(crate) fn no_get(inst: Inst, ctx: &Ctx) -> String {
    let resolved = matches!(ctx.path.last(), Some(Seg::Key(kv)) if kv.1.is_map());
    let name = match inst.py() {
        Py::Str(_) if resolved => "str",
        Py::List(_) if resolved => "list",
        _ => crate::rules_solo::type_name(inst.node),
    };
    format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&format!("'{name}' object has no attribute 'get'")))
}

fn render<'t>(parts: &[Part], inst: Inst<'t>, e: &VError<'t>) -> Option<String> {
    let mut out = String::new();
    for p in parts {
        match p {
            Part::Lit(s) => out.push_str(s),
            Part::Val(src, repr) => {
                let v = match src {
                    Src::Get(k, d) => match inst.py() {
                        Py::Dict(items) => items.into_iter().find(|(key, _)| matches!(key, Py::Str(s) if s == k)).map(|(_, v)| v),
                        _ => return None,
                    }
                    .unwrap_or_else(|| d.as_ref().map_or(Py::None, |d| Py::Str(d.clone().into()))),
                    Src::Instance => inst.py(),
                    Src::ErrInstance => match e.path_override.as_deref() {
                        Some(o) if e.path.is_empty() => crate::gather::instance(o, &e.schema_path),
                        _ => err_instance(inst, &e.path),
                    },
                    Src::ErrMessage => Py::Str(e.message.clone().into()),
                    Src::ErrPath0 | Src::ErrPathLast => match if matches!(src, Src::ErrPath0) { e.path.front() } else { e.path.back() } {
                        Some(Seg::Key(kv)) => py(&kv.0),
                        Some(Seg::Index(i)) => Py::Int(*i as i128),
                        None => Py::None,
                    },
                };
                out.push_str(&if *repr { v.repr() } else { v.str() });
            }
        }
    }
    Some(out)
}

enum Schemas {
    One(usize),
    /// `CfnLintJsonSchemaRegional`: one schema per region, `True` for a region not listed.
    Regional(Vec<(String, usize)>),
}

struct Bulk {
    rule: SchemaRule,
    msg: Msg,
    schemas: Schemas,
    on: bool,
    /// I3011's `validate`: only resources whose `Type` is one of these.
    only_types: Option<Vec<String>>,
    /// Text added to every error's message.
    after: String,
    /// `_clean_error` that writes the rule's own errors' messages with `message(None, err)`.
    clean_msg: bool,
    /// `validate` that rewrites the errors of a `false` schema: message template, new validator name.
    on_false: Option<(Vec<Part>, Option<String>, bool)>,
    /// I3013's `validate`: the schema by resource type (none: no error).
    by_type: Option<Vec<(String, usize)>>,
    /// `instance["Engine"] = instance["Engine"].lower()` before validating (see `rules_bulk2::lowered`).
    lower_engine: bool,
    /// `context.evolve(functions=[])`.
    no_functions: bool,
    /// A `validate` of its own in `rules_bulk2`.
    custom: Option<String>,
}

struct Data {
    rules: Vec<Bulk>,
    /// Each LZMA block of schemas: (offset in PACK, packed size, raw size) and its bytes once unpacked.
    blocks: Vec<(Vec<usize>, OnceLock<Vec<u8>>)>,
    /// Each schema: (block, start, length) of its JSON text and the schema once parsed.
    schemas: Vec<(Vec<usize>, OnceLock<Json>)>,
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

fn data() -> &'static Data {
    static D: OnceLock<Data> = OnceLock::new();
    D.get_or_init(|| {
        // header: raw size, packed size, LZMA of the rules (schemas by block and offset); then the schema blocks
        let word = |at: usize| u32::from_le_bytes([PACK[at], PACK[at + 1], PACK[at + 2], PACK[at + 3]]) as usize;
        let text = crate::lzma::decode_raw(&PACK[8..8 + word(4)], word(0)).expect("embedded schema rules");
        let root =parse_json(std::str::from_utf8(&text).expect("utf-8")).expect("embedded schema rules");
        let on: Vec<&str> = GATE.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('\t')).filter(|(_, rest)| rest.starts_with("on")).map(|(id, _)| id).collect();
        let s = |j: &Json, k: &str| j.get(k).and_then(Json::as_str).unwrap_or_default().to_string();
        let rules = root
            .get("rules")
            .map(Json::items)
            .unwrap_or_default()
            .iter()
            .map(|r| {
                let id = leak(&s(r, "id"));
                let msg = r.get("message").map(Json::items).unwrap_or_default();
                let arg = msg.get(1).and_then(Json::as_str).unwrap_or_default().to_string();
                let msg = match msg.first().and_then(Json::as_str) {
                    Some("err") => Msg::Err,
                    Some("const") => Msg::Const(arg),
                    Some("suffix") => Msg::Suffix(arg),
                    Some("tpl") => template(msg.get(1).map(Json::items).unwrap_or_default()),
                    _ => Msg::Short,
                };
                let schema = r.get("schema");
                let schemas = match schema {
                    Some(Json::Obj(m)) => Schemas::Regional(m.iter().map(|(k, v)| (k.clone(), index(v))).collect()),
                    Some(v) => Schemas::One(index(v)),
                    None => Schemas::One(0),
                };
                let keywords: Vec<&'static str> = r.get("keywords").map(Json::items).unwrap_or_default().iter().filter_map(Json::as_str).map(leak).collect();
                let rule_set: Vec<(&'static str, &'static str)> = r.get("rule_set").map(Json::entries).unwrap_or_default().iter().filter_map(|(k, v)| Some((leak(k), leak(v.as_str()?)))).collect();
                let rule = SchemaRule {
                    id,
                    shortdesc: leak(&s(r, "shortdesc")),
                    keywords: Box::leak(keywords.into_boxed_slice()),
                    schema: "",
                    rule_set: Box::leak(rule_set.into_boxed_slice()),
                    all_matches: matches!(r.get("all_matches"), Some(Json::Bool(true))),
                    setup: Setup::Standard,
                };
                let clean_msg = matches!(r.get("clean_msg"), Some(Json::Bool(true)));
                let on_false = r.get("on_false").map(|f| {
                    let parts = f.get("parts").map(|p| template_parts(p.items())).unwrap_or_default();
                    (parts, f.get("validator").and_then(Json::as_str).map(str::to_string), matches!(f.get("skip_functions"), Some(Json::Bool(true))))
                });
                let only_types = r.get("only_types").map(|l| l.items().iter().filter_map(Json::as_str).map(str::to_string).collect());
                let by_type = r.get("by_type").map(|m| m.entries().iter().map(|(k, v)| (k.clone(), index(v))).collect());
                let flag = |k: &str| matches!(r.get(k), Some(Json::Bool(true)));
                let custom = r.get("custom").and_then(Json::as_str).map(str::to_string);
                Bulk { on: on.contains(&id), rule, msg, schemas, only_types, after: s(r, "after"), by_type, clean_msg, on_false, lower_engine: flag("lower_engine"), no_functions: flag("no_functions"), custom }
            })
            .collect();
        let nums = |j: &Json| j.items().iter().map(index).collect::<Vec<_>>();
        let blocks = root.get("blocks").map(Json::items).unwrap_or_default().iter().map(|b| (nums(b), OnceLock::new())).collect();
        let schemas = root.get("offsets").map(Json::items).unwrap_or_default().iter().map(|o| (nums(o), OnceLock::new())).collect();
        Data { rules, blocks, schemas }
    })
}

/// Schema `i`, parsed the first time a rule validates with it; its block is unpacked the first time too, so a template
/// no rule of this module looks at parses nothing.
fn schema(i: usize) -> &'static Json {
    static TRUE: Json = Json::Bool(true);
    let d = data();
    let Some((at, parsed)) = d.schemas.get(i) else { return &TRUE };
    parsed.get_or_init(|| {
        let (block, start, len) = (at[0], at[1], at[2]);
        let (b, raw) = &d.blocks[block];
        let raw = raw.get_or_init(|| {
            let base = 8 + u32::from_le_bytes([PACK[4], PACK[5], PACK[6], PACK[7]]) as usize;
            let (from, packed, size) = (base + b[0], b[1], b[2]);
            crate::lzma::decode_raw(&PACK[from..from + packed], size).expect("embedded schema rules")
        });
        parse_json(std::str::from_utf8(&raw[start..start + len]).expect("utf-8")).expect("embedded schema rules")
    })
}

fn index(j: &Json) -> usize {
    match j {
        Json::Int(i) => *i as usize,
        _ => usize::MAX,
    }
}

/// Every rule id the data carries, the ones on by default first.
pub fn ids() -> (Vec<&'static str>, Vec<&'static str>) {
    let d = data();
    let with_children = |on: bool| d.rules.iter().filter(|b| b.on == on).flat_map(|b| Some(b.rule.id).into_iter().chain(children(b))).collect();
    (with_children(true), with_children(false))
}

/// The child rules of `rule_set` no other module reports, printed when their parent is (E6001's `required`/`type`).
const CHILDREN: [&str; 2] = ["E6002", "E6003"];

fn children(b: &Bulk) -> impl Iterator<Item = &'static str> + '_ {
    b.rule.rule_set.iter().map(|(_, c)| *c).filter(|c| CHILDREN.contains(c))
}

/// Whether a rule of this module is printed (a child rule of `rule_set` counts as its parent's).
pub fn reported(rule: &str) -> Option<&'static str> {
    data().rules.iter().filter(|b| b.on || crate::rules::unproven()).find_map(|b| (b.rule.id == rule).then_some(b.rule.id).or_else(|| children(b).find(|c| *c == rule)))
}

thread_local! {
    /// The regions to check; empty when the template's own list cannot be followed (`ALL_REGIONS`, not a list):
    /// the regional rules stay silent then. `off`: YAML merge keys or `configure_rules` that cfn-rs does not apply.
    static STATE: RefCell<(bool, Vec<String>)> = const { RefCell::new((false, Vec::new())) };
}

/// The template's regions (`cfn.regions`), every known region for `ALL_REGIONS`.
pub fn regions() -> Vec<String> {
    let r = STATE.with(|s| s.borrow().1.clone());
    if r.is_empty() { crate::fn_schema::all_regions() } else { r }
}

fn str_of(n: &Node) -> Option<String> {
    match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        _ => None,
    }
}

fn has_key(n: &Node, key: &str) -> bool {
    n.entries().iter().any(|(k, v)| matches!(&k.kind, Kind::Scalar { value, plain: true } if value == key) || has_key(v, key)) || n.items().iter().any(|v| has_key(v, key))
}

/// Read what the rules need from the whole template, before E1001 walks it.
pub fn prepare(template: &Node) {
    let config = template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config"));
    let off = has_key(template, "<<") || crate::providers::rule_config_unported();
    let cli = crate::providers::cli_regions();
    let regions = match config.and_then(|c| c.get("regions")) {
        _ if !cli.is_empty() => cli,
        None => vec!["us-east-1".to_string()],
        Some(list) if list.is_seq() && !list.items().is_empty() => {
            let names: Option<Vec<String>> = list.items().iter().map(str_of).collect();
            names.filter(|n| !n.iter().any(|r| r == "ALL_REGIONS")).unwrap_or_default()
        }
        Some(_) => Vec::new(),
    };
    STATE.with(|s| *s.borrow_mut() = (off, regions));
    crate::rules_bulk2::prepare(template);
}

/// cfn-lint's runner drops a match at `Resources/<name>/...` when that resource lists the rule in its own
/// `Metadata: cfn-lint: config: ignore_checks`, unless a template `mandatory_checks` prefix keeps it.
pub fn suppressed(_template: &Node, rule: &str, path: &[Seg]) -> bool {
    if !data().rules.iter().any(|b| b.rule.id == rule) {
        return false;
    }
    crate::rules_resources::ignored_by_resource(rule, path)
}

/// The rule's `message(instance, err)`.
fn message<'t>(b: &Bulk, inst: Inst<'t>, e: &VError<'t>, ctx: &Ctx<'t>) -> String {
    match &b.msg {
        Msg::Short => b.rule.shortdesc.to_string(),
        Msg::Err => e.message.clone(),
        Msg::Const(s) => s.clone(),
        Msg::Suffix(s) => format!("{}{s}", e.message),
        Msg::Tpl(cases) => fill(cases, inst, e).unwrap_or_else(|| no_get(inst, ctx)),
    }
}

/// `CfnLintJsonSchema._iter_errors` with the rule's `message`.
fn iter_errors<'t>(b: &Bulk, schema: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let errs: Vec<VError> = Validator::new(schema, &crate::rules_schema::Registry).iter_errors(inst, schema, ctx).into_iter().filter(|e| !e.unknown).collect();
    if b.rule.all_matches {
        return errs
            .into_iter()
            .map(|e| {
                let mut e = clean(e, &b.rule);
                if b.clean_msg && e.rule == Some(b.rule.id) {
                    e.message = message(b, inst, &e, ctx);
                }
                e
            })
            .collect();
    }
    // E3724 (cfn-lint 1.63 `GlobalsTransform._iter_errors`): errors that already carry a rule (function validators met
    // inside `Globals`) keep it and follow; only the rule's own schema errors compete for the best match
    let (own, foreign): (Vec<VError>, Vec<VError>) = if b.custom.as_deref() == Some("E3724") {
        // the errors cfn-lint creates with `rule=self` or stamps (`err.rule = self`): Fn::Length, Fn::ToJsonString, the
        // dynamic references, the GetAtt/Ref formats, W1028, the resolved-value rules, E8007; a `Ref` to an unknown
        // name has none (mut/007781: E3724 `'KhongCo' is not one of []`)
        const STAMPED: [&str; 20] = ["E1030", "E1031", "E1050", "E1051", "E1052", "E1027", "W1051", "W1053", "W1054", "E1040", "E1041", "W1028", "W1030", "W1031", "W1032", "W1033", "W1034", "W1035", "W1036", "E8007"];
        errs.into_iter().partition(|e| e.rule.is_none_or(|r| !STAMPED.contains(&r)))
    } else {
        // cfn-lint 1.63 `CfnLintJsonSchema._iter_errors`: warnings and informational findings of other rules (W1028 for
        // an unreachable branch...) are not this rule's finding and leave the best match
        (errs.into_iter().filter(|e| e.rule.is_none_or(|r| r.starts_with('E'))).collect(), Vec::new())
    };
    best_match(own)
        .map(|mut e| {
            e.message = message(b, inst, &e, ctx);
            e.context.clear();
            e.rule = Some(b.rule.id);
            e
        })
        .into_iter()
        .chain(foreign)
        .collect()
}

/// The rules of this module registered for a `cfnLint` keyword.
pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let (off, regions) = STATE.with(|s| s.borrow().clone());
    let mut out = Vec::new();
    if off {
        return out;
    }
    let d = data();
    let truthy = Json::Bool(true);
    let mut lower = false;
    for b in d.rules.iter().filter(|b| b.rule.keywords.contains(&keyword)) {
        // the rules lowering `Engine` change the template for every rule after them, reported or not
        lower |= b.lower_engine;
        if !(b.on || crate::rules::unproven()) {
            continue;
        }
        let inst = if lower { crate::rules_bulk2::lowered(inst) } else { inst };
        let functions = if b.no_functions { Vec::new() } else { ctx.functions.clone() };
        let mut errs = Vec::new();
        if let Some(types) = &b.only_types {
            let ty = inst.node.get("Type").map(py);
            if !matches!(ty, Some(Py::Str(t)) if types.iter().any(|x| *x == t)) {
                continue;
            }
        }
        let by_type = match &b.by_type {
            Some(per) => {
                let mut ty = keyword.strip_prefix("Resources/").and_then(|k| k.split('/').next()).unwrap_or_default().to_string();
                // `Resources/*/...` (E3055): the type of the resource in the path; a name that is not a string, or a
                // resource without a string `Type` (not in `context.resources`), and the rule says nothing
                if ty == "*" {
                    match ctx.path.get(1) {
                        Some(Seg::Key((name, res))) if matches!(py(name), Py::Str(_)) => match res.get("Type").map(py) {
                            Some(Py::Str(t)) => ty = t.to_string(),
                            _ => continue,
                        },
                        _ => continue,
                    }
                }
                match per.iter().find(|(t, _)| *t == ty).or_else(|| per.iter().find(|(t, _)| t == "*")) {
                    Some((_, i)) => Some(*i),
                    None => continue,
                }
            }
            None => None,
        };
        match &b.schemas {
            Schemas::One(i) => {
                let c = Ctx { validate_dynamic_references: false, add_cfn_lint_keyword: false, unresolvable: true, swaps: ctx.swaps | crate::schema::SWAP_PLAIN_TYPE, functions: functions.clone(), ..ctx.clone() };
                let schema = schema(by_type.unwrap_or(*i));
                errs = match &b.custom {
                    Some(custom) => crate::rules_bulk2::validate(custom, b.rule.id, schema, inst, &c, ctx, &|s, i, c| iter_errors(b, s, i, c)),
                    None => iter_errors(b, schema, inst, &c),
                };
            }
            // E3025 with a dynamic reference as `Engine`: cfn-lint reports nothing there (mutant lo/007768)
            Schemas::Regional(_) if b.lower_engine && crate::rules_bulk2::dynamic_engine(inst) => {}
            Schemas::Regional(per) => {
                // the resource walk only carries the regions where the resource type exists (E3006 reports the rest)
                let ty = keyword.strip_prefix("Resources/").and_then(|k| k.split('/').next());
                for region in regions.iter().filter(|r| ty.is_none_or(|t| crate::providers::has_type(r, t))) {
                    let schema = per.iter().find(|(r, _)| r == region).map_or(&truthy, |(_, i)| schema(*i));
                    let c = Ctx { functions: functions.clone(), ..ctx.clone() };
                    for mut e in iter_errors(b, schema, inst, &c) {
                        e.message = format!("{} in {}", e.message, crate::load::py_repr(region));
                        errs.push(e);
                    }
                }
            }
        }
        for mut e in errs {
            if let (Some((parts, validator, skip_functions)), Some("")) = (&b.on_false, e.keyword.as_deref()) {
                // cfn-lint 1.63 (E3683): a forbidden property set by an intrinsic function stays silent
                if *skip_functions
                    && let Some(Seg::Key((_, v))) = e.path.back()
                    && crate::schema::is_function(&Inst::of(v)).is_some_and(|(k, _)| functions.contains(&k))
                {
                    continue;
                }
                e.message = render(parts, inst, &e).unwrap_or_else(|| no_get(inst, ctx));
                if validator.is_some() {
                    e.keyword = validator.clone();
                }
            }
            e.message.push_str(&b.after);
            if e.rule.is_none() && e.keyword.is_none() {
                e.rule = Some(b.rule.id);
            }
            out.push(e);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    //! `tests/bulk/expected.txt` is cfn-lint 1.61.0's output (an isolated user, `-c I`) on the same files, for the rules
    //! of this module.
    use super::*;

    #[test]
    fn data_loads_and_gate_names_known_rules() {
        let (on, off) = ids();
        assert!(on.len() + off.len() >= 50);
        for line in GATE.lines().filter(|l| !l.starts_with('#')) {
            let id = line.split('\t').next().unwrap();
            assert!(on.contains(&id) || off.contains(&id), "{id} not in data");
        }
    }

    #[test]
    fn bulk_templates_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/bulk");
        let expected = std::fs::read_to_string(dir.join("expected.txt")).unwrap();
        let (on, _) = ids();
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.ends_with(".yaml")).collect();
        names.sort();
        let mut got = Vec::new();
        for name in &names {
            let t = crate::load::load(&std::fs::read_to_string(dir.join(name)).unwrap()).ok().flatten().unwrap();
            for f in crate::rules::run(&t).iter().filter(|f| on.contains(&f.rule)) {
                got.push(format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message));
            }
        }
        got.sort();
        got.dedup();
        // lines cfn-rs leaves out on purpose (silent rather than guessed), each with its reason in missed.txt
        let missed = std::fs::read_to_string(dir.join("missed.txt")).unwrap();
        let skip: Vec<&str> = missed.lines().filter(|l| !l.starts_with('#')).collect();
        let mut want: Vec<&str> = expected.lines().filter(|l| on.iter().any(|id| l.contains(&format!(":{id}:"))) && !skip.contains(l)).collect();
        want.sort_unstable();
        assert_eq!(got, want);
    }
}
