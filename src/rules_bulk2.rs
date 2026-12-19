//! The schema rules of `data/schema-rules.bin` whose `validate` adds a step of its own (ported by hand from cfn-lint
//! 1.61.0): `scripts/dump_schema_rules.py` marks them in its `CUSTOM` table, `src/rules_bulk.rs` runs them through the
//! same generic runner and calls in here for the step. The gate (`data/schema-rules-gate.tsv`) still decides which
//! are reported.
use crate::load::{Kind, Node};
use crate::schema::{Ctx, Inst, Json, Py, Seg, VError, Validator, py};
use std::cell::RefCell;

/// Python's truth value of a plain value.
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

fn entry<'t>(n: &'t Node, key: &str) -> Option<&'t (Node, Node)> {
    n.entries().iter().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key))
}

/// Read what the rules need from the whole template.
pub fn prepare(template: &Node) {
    // the copies are found by the address of the properties they stand for: a later template can be loaded at the
    // addresses an earlier one has freed, and would be handed that template's copy (seen as a W3691 that came and
    // went between identical runs)
    LOWERED.with(|l| l.borrow_mut().clear());
    NO_CONDITIONS.with(|n| n.set(template.get("Conditions").is_some_and(|c| !c.is_map())));
    let has = |name: &str| template.get("Transform").is_some_and(|x| if x.is_seq() { x.items().iter().any(|n| n.as_str() == Some(name)) } else { x.as_str() == Some(name) });
    TRANSFORMS.with(|t| t.set((has("AWS::Serverless-2016-10-31"), has("AWS::LanguageExtensions"))));
}

/// The template has the serverless transform (set by `prepare`).
pub fn serverless() -> bool {
    TRANSFORMS.with(|t| t.get().0)
}

/// `cfnlint.helpers.FUNCTION_RULES` and `Condition`: what the `Rules` section allows (E1701, E1702).
const RULE_FUNCTIONS: [&str; 11] = ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Fn::Contains", "Fn::EachMemberEquals", "Fn::EachMemberIn", "Fn::RefAll", "Fn::ValueOf", "Fn::ValueOfAll", "Condition"];

fn type_schema(t: &str) -> Json {
    Json::Obj(vec![("type".to_string(), Json::Str(t.to_string()))])
}

/// The value holds a `Ref`, `Fn::GetAtt` or `Fn::Sub` somewhere (E6102 validates a function with no resources: not
/// ported, silent).
fn has_ref(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| matches!(py(k), Py::Str(s) if s == "Ref" || s == "Fn::GetAtt" || s == "Fn::Sub") || has_ref(v)) || n.items().iter().any(has_ref)
}

thread_local! {
    /// The template's `Conditions` is there but not a mapping.
    static NO_CONDITIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The template's transforms: (serverless, language extensions).
    static TRANSFORMS: std::cell::Cell<(bool, bool)> = const { std::cell::Cell::new((false, false)) };
    /// Properties already copied with a lowercase `Engine` (by address), so a template leaks one copy each at most.
    static LOWERED: RefCell<Vec<(usize, &'static Node)>> = const { RefCell::new(Vec::new()) };
}

/// `instance["Engine"] = instance["Engine"].lower()` of E3025, E3062, E3682 and E3691. cfn-lint writes it into the
/// template itself, so every rule run after one of them on the same properties sees the lowercase engine too.
pub fn lowered(inst: Inst<'_>) -> Inst<'_> {
    let Some((_, engine)) = entry(inst.node, "Engine") else { return inst };
    let Py::Str(value) = py(engine) else { return inst };
    let lower = value.to_lowercase();
    if lower == value {
        return inst;
    }
    let at = inst.node as *const Node as usize;
    let node = LOWERED.with(|l| {
        if let Some((_, n)) = l.borrow().iter().find(|(a, _)| *a == at) {
            return *n;
        }
        let mut copy = inst.node.clone();
        if let Kind::Map(entries) = &mut copy.kind {
            for (k, v) in entries.iter_mut() {
                if matches!(py(k), Py::Str(s) if s == "Engine") {
                    v.kind = Kind::Scalar { value: lower.clone(), plain: false };
                    break;
                }
            }
        }
        let leaked: &'static Node = Box::leak(Box::new(copy));
        l.borrow_mut().push((at, leaked));
        leaked
    });
    Inst { node, ..inst }
}

/// `Engine` is a dynamic reference (`{{resolve:...}}`).
pub fn dynamic_engine(inst: Inst<'_>) -> bool {
    entry(inst.node, "Engine").is_some_and(|(_, v)| matches!(py(v), Py::Str(s) if s.starts_with("{{resolve:")))
}

/// The rule's own `validate` around the generic one (`iter`: the rule's `_iter_errors` with a schema; `ctx`: the
/// generic runner's context, `outer`: the one the `cfnLint` keyword was called with).
pub fn validate<'t>(custom: &str, id: &'static str, schema: &Json, inst: Inst<'t>, ctx: &Ctx<'t>, outer: &Ctx<'t>, iter: &dyn Fn(&Json, Inst<'t>, &Ctx<'t>) -> Vec<VError<'t>>) -> Vec<VError<'t>> {
    match custom {
        // E3015, E6005: `{"enum": list(conditions)}` for a string
        "conditions" => {
            if !Validator::is_type(&inst, "string") {
                return Vec::new();
            }
            // cfn-lint 1.64: CloudFormation accepts an empty string Condition
            if matches!(py(inst.node), Py::Str(s) if s.is_empty()) {
                return Vec::new();
            }
            // a `Conditions` section that is not a mapping leaves cfn-lint with no condition at all
            let Some(names) = crate::rules_resources::conditions().or_else(|| NO_CONDITIONS.with(|n| n.get()).then(Vec::new)) else { return Vec::new() };
            let schema = Json::Obj(vec![("enum".to_string(), Json::Arr(names.into_iter().map(Json::Str).collect()))]);
            iter(&schema, inst, outer)
        }
        "E6101" => value(id, inst, outer),
        // E6001: the outputs schema, whose `patternProperties` reach the `Outputs/*` rules (E6101, E6005, E6102)
        "E6001" => {
            let swaps = outer.swaps | crate::schema::SWAP_PLAIN_TYPE | crate::schema::SWAP_PATTERN_LINT;
            iter(schema, inst, &Ctx { add_cfn_lint_keyword: false, strict_types: false, swaps, ..outer.clone() })
        }
        "E3048" => iter(schema, inst, ctx)
            .into_iter()
            .map(|mut e| {
                if e.keyword.as_deref() == Some("not") {
                    e.message = "'PlacementConstraints' isn't supported for Fargate tasks".to_string();
                    e.path = entry(inst.node, "PlacementConstraints").map(Seg::Key).into_iter().collect();
                }
                e
            })
            .collect(),
        "E3692" => iter(schema, inst, ctx).into_iter().map(|e| multi_az(inst, e)).collect(),
        "E3063" => {
            if entry(inst.node, "DataSources").is_some() && entry(inst.node, "Features").is_some() {
                let mut e = VError::new("Both 'DataSources' and 'Features' were provided. You can provide only one; it is recommended to use 'Features'.");
                e.rule = Some(id);
                return vec![e];
            }
            Vec::new()
        }
        // a rule function (`Fn::EachMemberEquals`...): cfn-rs has no validator for them, silent rather than guessed
        "boolean" if matches!(inst.node.entries(), [(f, _)] if matches!(py(f), Py::Str(s) if RULE_FUNCTIONS.contains(&&*s))) => Vec::new(),
        "boolean" => iter(&type_schema("boolean"), inst, &Ctx { functions: RULE_FUNCTIONS.to_vec(), add_cfn_lint_keyword: false, ..outer.clone() }),
        // only a function can resolve: an object or a list that is no function fails `type` whatever it holds
        // (`{"Fn::Join ": [...]}` with a trailing space, corpus/mut/000311.json; tests/e6102)
        "E6102" => {
            let functions: Vec<&str> = crate::schema::FUNCTIONS.iter().copied().filter(|f| *f != "Fn::GetStackOutput").collect();
            let is_fn = matches!(inst.node.entries(), [(k, _)] if matches!(py(k), Py::Str(s) if functions.contains(&&*s)));
            if is_fn && has_ref(inst.node) {
                return Vec::new();
            }
            iter(&type_schema("string"), inst, &Ctx { functions, ..outer.clone() })
        }
        "E3724" => {
            if !inst.node.is_map() {
                return Vec::new();
            }
            if !TRANSFORMS.with(|t| t.get().0) {
                let mut e = VError::new("'Globals' section requires the serverless transform 'AWS::Serverless-2016-10-31'");
                e.rule = Some(id);
                return vec![e];
            }
            iter(schema, inst, &Ctx { functions: crate::schema::FUNCTIONS.to_vec(), strict_types: false, ..ctx.clone() })
        }
        // E1700: like E6001 (cfn-lint also empties `resources`: a `Ref` in a rule is not checked here)
        "E1700" => {
            let swaps = outer.swaps | crate::schema::SWAP_PLAIN_TYPE | crate::schema::SWAP_PATTERN_LINT;
            iter(schema, inst, &Ctx { add_cfn_lint_keyword: false, strict_types: false, swaps, ..outer.clone() })
        }
        "E3016" => {
            let loose = Ctx { functions: crate::schema::FUNCTIONS.to_vec(), strict_types: false, ..outer.clone() };
            if let Some(kv) = entry(inst.node, "UpdatePolicy") {
                let select = matches!(kv.1.entries(), [(f, _)] if matches!(py(f), Py::Str(s) if s == "Fn::Select"));
                if select && !TRANSFORMS.with(|t| t.get().1) {
                    let mut e = VError::new(format!("{} is not of type 'object'", py(&kv.1).repr()));
                    e.keyword = Some("type".into());
                    e.path.push_back(Seg::Key(kv));
                    e.rule = Some(id);
                    return vec![e];
                }
            }
            iter(schema, inst, &loose)
        }
        // E3055: `CreationPolicy` as `Fn::Select` without the language extensions is not an object; else the type's
        // schema with every function and loose types
        "E3055" => {
            if matches!(inst.node.entries(), [(f, _)] if matches!(py(f), Py::Str(s) if s == "Fn::Select")) && !TRANSFORMS.with(|t| t.get().1) {
                let mut e = VError::new(format!("{} is not of type 'object'", py(inst.node).repr()));
                e.keyword = Some("type".into());
                e.rule = Some(id);
                return vec![e];
            }
            iter(schema, inst, &Ctx { functions: crate::schema::FUNCTIONS.to_vec(), strict_types: false, ..outer.clone() })
        }
        // E3051: no check for an AppConfig or ChangeCalendar `DocumentType` (any `Fn::If` branch); a string is decoded (functions off) and
        // its nodes keep their own positions in the string, as cfn-lint's; a string that does not decode: silent
        "E3051" => {
            fn appconfig(n: &Node) -> bool {
                match n.entries() {
                    [(f, Node { kind: Kind::Seq(b), .. })] if matches!(py(f), Py::Str(s) if s == "Fn::If") && b.len() == 3 => b[1..].iter().any(appconfig),
                    // cfn-lint 1.64 `_EXCLUDED_DOCUMENT_TYPES`: a ChangeCalendar holds iCalendar text
                    _ => matches!(py(n), Py::Str(s) if s == "ApplicationConfiguration" || s == "ApplicationConfigurationSchema" || s == "ChangeCalendar"),
                }
            }
            let Some(Seg::Key((_, res))) = ctx.path.get(1) else { return Vec::new() };
            if res.get("Properties").and_then(|p| p.get("DocumentType")).is_some_and(appconfig) {
                return Vec::new();
            }
            let strict = Ctx { strict_types: true, ..outer.clone() };
            // every error, its own message (the rule's `validate` replaces the base one)
            let raw = |s: &Json, i: Inst<'t>, c: &Ctx<'t>| -> Vec<VError<'t>> { Validator::new(s, &crate::rules_schema::Registry).iter_errors(i, s, c).into_iter().filter(|e| !e.unknown).collect() };
            let mut errs = if Validator::is_type(&inst, "string") {
                let Py::Str(text) = py(inst.node) else { return Vec::new() };
                let doc = match crate::load::load_root(&text) {
                    Ok(Some(doc)) => doc,
                    // a tab or an unknown escape: cfn-lint tries its JSON decoder next (not ported, silent)
                    Err(ps) if !ps.first().is_some_and(|p| p.message.contains("found character '\\t'") || p.message.contains("unknown escape")) => {
                        let mut e = VError::new(format!("Document is not valid ({})", crate::load::py_repr(&ps[0].message)));
                        e.keyword = Some("type".into());
                        e.rule = Some(id);
                        return vec![e];
                    }
                    _ => return Vec::new(),
                };
                // the decoded document lives as long as the run (small, never freed: no address is reused)
                let doc: &'t Node = Box::leak(Box::new(doc));
                raw(schema, Inst::of(doc), &Ctx { functions: Vec::new(), ..strict })
            } else {
                raw(schema, inst, &strict)
            };
            for e in &mut errs {
                if !e.keyword.as_deref().is_some_and(|k| k.starts_with("fn_") || k == "cfnLint") {
                    e.rule = Some(id);
                }
            }
            errs
        }
        "E3505" => own_errors(id, schema, inst, ctx)
            .into_iter()
            .filter_map(|mut e| {
                if e.rule == Some(id) {
                    // `err.schema.get('minimum')`: only the `minimum` of the gathered schema is the rule's own
                    let min = e.message.rsplit_once(" is less than the minimum of ").filter(|_| e.keyword.as_deref() == Some("minimum"))?.1.to_string();
                    let at = match e.path_override.as_deref() {
                        Some(o) if e.path.is_empty() => crate::gather::instance(o, &e.schema_path),
                        _ => crate::rules_bulk::err_instance(inst, &e.path),
                    };
                    e.message = format!("Queue visibility timeout ({}) is less than Function timeout ({min}) seconds", at.repr());
                }
                Some(e)
            })
            .collect(),
        "W3664" => crate::rules_schema::best_match(own_errors(id, schema, inst, ctx))
            .map(|mut e| {
                let friendly = PRINCIPALS.iter().find(|(p, _)| e.keyword.as_deref() == Some("pattern") && e.message.ends_with(&format!(" does not match {}", crate::load::py_repr(p))));
                if let Some((_, f)) = friendly {
                    e.message = format!("Principal {} does not match expected service principal {}", crate::rules_bulk::err_instance(inst, &e.path).repr(), crate::load::py_repr(f));
                }
                e.context.clear();
                e.rule = Some(id);
                e
            })
            .into_iter()
            .collect(),
        // E3046: the base `validate` without `unresolvable_function_mode` and without the plain `cfn_type`
        "E3046" => iter(schema, inst, &Ctx { validate_dynamic_references: false, add_cfn_lint_keyword: false, ..outer.clone() }),
        // E3663: `f"{err.instance!r} is a reserved variable name, one of {enum!r}"` on every error
        "E3663" => {
            let names = schema.get("propertyNames").and_then(|p| p.get("not")).and_then(|n| n.get("enum")).map_or(Py::None, |e| py_of(e));
            iter(schema, inst, ctx)
                .into_iter()
                .map(|mut e| {
                    let at = match (e.schema_path.front().map(String::as_str), e.path.len(), e.path.front()) {
                        (Some("propertyNames"), 1, Some(Seg::Key(kv))) => py(&kv.0),
                        _ => crate::rules_bulk::err_instance(inst, &e.path),
                    };
                    e.message = format!("{} is a reserved variable name, one of {}", at.repr(), names.repr());
                    e
                })
                .collect()
        }
        // E3682: the best error, its message the instance's Aurora-only keys
        "E3682" if !inst.node.is_map() => Vec::new(),
        "E3682" => crate::rules_schema::best_match(own_errors(id, schema, inst, ctx))
            .map(|mut e| {
                const KEYS: [&str; 7] = ["AllocatedStorage", "BackupRetentionPeriod", "CopyTagsToSnapshot", "DeletionProtection", "EnableIAMDatabaseAuthentication", "MasterUserPassword", "StorageEncrypted"];
                let extra: Vec<Py> = inst.node.entries().iter().map(|(k, _)| py(k)).filter(|k| matches!(k, Py::Str(s) if KEYS.contains(&&**s))).collect();
                e.message = format!("Additional properties are not allowed ({})", Py::List(extra).repr());
                e.context.clear();
                e.rule = Some(id);
                e
            })
            .into_iter()
            .collect(),
        // E3686: a false schema names the property (`err.path[0]`), with the engine mode when it is one of two
        "E3686" if !inst.node.is_map() => Vec::new(),
        "E3686" => crate::rules_schema::best_match(own_errors(id, schema, inst, ctx))
            .map(|mut e| {
                if e.keyword.as_deref() == Some("") {
                    let first = match e.path.front() {
                        Some(Seg::Key(kv)) => py(&kv.0).repr(),
                        Some(Seg::Index(i)) => i.to_string(),
                        None => "None".to_string(),
                    };
                    let mode = entry(inst.node, "EngineMode").map(|kv| py(&kv.1)).filter(|m| matches!(m, Py::Str(s) if s == "serverless" || s == "provisioned"));
                    e.message = match mode {
                        Some(m) => format!("EngineMode {}  doesn't allow additional properties {first}", m.repr()),
                        None => format!("Additional properties are not allowed ({first})"),
                    };
                }
                e.context.clear();
                e.rule = Some(id);
                e
            })
            .into_iter()
            .collect(),
        // E3502: the message by the `const` the gathered dead-letter queue sets (`bool_compare`)
        "E3502" => own_errors(id, schema, inst, ctx)
            .into_iter()
            .map(|mut e| {
                let expected = e.message.strip_suffix(" was expected").filter(|_| e.keyword.as_deref() == Some("const")).map(|x| match x {
                    "True" => Some(true),
                    "False" => Some(false),
                    s if s.len() >= 2 && (s.starts_with('\'') || s.starts_with('"')) => Some(s[1..s.len() - 1].to_lowercase() == "true"),
                    _ => None,
                });
                e.message = match expected.flatten() {
                    Some(true) => "Source queue type 'standard' does not match destination queue type 'FIFO'",
                    Some(false) => "Source queue type 'FIFO' does not match destination queue type 'standard'",
                    None => "Validate SQS DLQ queues are the same type",
                }
                .to_string();
                e
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// A schema value as a Python value (for its `repr`).
fn py_of(j: &Json) -> Py<'static> {
    match j {
        Json::Arr(a) => Py::List(a.iter().map(py_of).collect()),
        Json::Str(s) => Py::Str(s.clone().into()),
        _ => Py::None,
    }
}

/// E3724's `match`: every `IgnoreGlobals` entry of a serverless resource must name a key of its `Globals` section.
pub fn ignore_globals(template: &Node, out: &mut Vec<crate::rules::Finding>) {
    use crate::rules::PathSeg;
    if crate::rules_bulk::reported("E3724").is_none() {
        return;
    }
    let intrinsic = |n: &Node| matches!(n.entries(), [(k, _)] if matches!(py(k), Py::Str(s) if crate::schema::FUNCTIONS.contains(&&*s) || ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition"].contains(&&*s)));
    let sam = template.get("Transform").is_some_and(|x| x.items().iter().chain(Some(x)).any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")));
    let Some(globals) = template.get("Globals").filter(|g| sam && g.is_map() && !intrinsic(g)) else { return };
    let Some(resources) = template.get("Resources").filter(|r| r.is_map()) else { return };
    const MAP: [(&str, &str); 8] = [
        ("AWS::Serverless::Function", "Function"),
        ("AWS::Serverless::Api", "Api"),
        ("AWS::Serverless::HttpApi", "HttpApi"),
        ("AWS::Serverless::SimpleTable", "SimpleTable"),
        ("AWS::Serverless::StateMachine", "StateMachine"),
        ("AWS::Serverless::LayerVersion", "LayerVersion"),
        ("AWS::Serverless::CapacityProvider", "CapacityProvider"),
        ("AWS::Serverless::WebSocketApi", "WebSocketApi"),
    ];
    for (name, resource) in resources.entries() {
        let Some((_, ignore)) = entry(resource, "IgnoreGlobals") else { continue };
        let Some(Py::Str(ty)) = entry(resource, "Type").map(|kv| py(&kv.1)) else { continue };
        let (Some((_, key)), true) = (MAP.iter().find(|(t, _)| *t == ty), ignore.is_seq()) else { continue };
        let Some((_, props)) = entry(globals, key).filter(|kv| kv.1.is_map() && !intrinsic(&kv.1)) else { continue };
        // `sorted(set(keys))`: keys that are no strings would make Python compare mixed types (silent here)
        let Some(mut valid) = props.entries().iter().map(|(k, _)| match py(k) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect::<Option<Vec<String>>>() else { continue };
        valid.sort();
        valid.dedup();
        // the resource's own `Metadata: cfn-lint: config: ignore_checks` (silent rather than guessed with mandatory_checks)
        let ignored = resource.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("ignore_checks")).is_some();
        let Py::Str(rname) = py(name) else { continue };
        for (idx, item) in ignore.items().iter().enumerate() {
            let Py::Str(s) = py(item) else { continue };
            if ignored || intrinsic(item) || valid.iter().any(|v| *v == s) {
                continue;
            }
            let list = Py::List(valid.iter().map(|v| Py::Str(v.clone().into())).collect()).repr();
            let message = format!("{} is not a valid global property for {}. Valid properties are: {list}", Py::Str(s.clone()).repr(), crate::load::py_repr(key));
            let path = vec![PathSeg::Key("Resources".into()), PathSeg::Key(rname.to_string()), PathSeg::Key("IgnoreGlobals".into()), PathSeg::Num(idx.to_string())];
            out.push(crate::rules::Finding { path: Some(path), parent: None, rule: "E3724", message, start: item.start, end: item.end });
        }
    }
}

/// W3664's `_pattern_to_friendly`.
const PRINCIPALS: [(&str, &str); 9] = [
    ("^apigateway\\.amazonaws\\.com$", "apigateway.amazonaws.com"),
    ("^cognito-idp\\.amazonaws\\.com$", "cognito-idp.amazonaws.com"),
    ("^config\\.amazonaws\\.com$", "config.amazonaws.com"),
    ("^elasticloadbalancing\\.amazonaws\\.com$", "elasticloadbalancing.amazonaws.com"),
    ("^events\\.amazonaws\\.com$", "events.amazonaws.com"),
    ("^iot\\.amazonaws\\.com$", "iot.amazonaws.com"),
    ("^logs(\\.[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]+)?\\.amazonaws\\.com$", "logs.amazonaws.com or logs.<region>.amazonaws.com"),
    ("^s3\\.amazonaws\\.com$", "s3.amazonaws.com"),
    ("^sns\\.amazonaws\\.com$", "sns.amazonaws.com"),
];

/// `CfnLintJsonSchema._iter_errors` before the rule's `message`: the errors and their rule (`_clean_error`).
fn own_errors<'t>(id: &'static str, schema: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    Validator::new(schema, &crate::rules_schema::Registry)
        .iter_errors(inst, schema, ctx)
        .into_iter()
        .filter(|e| !e.unknown)
        .map(|mut e| {
            if e.rule.is_none() && !e.keyword.as_deref().is_some_and(|k| k.starts_with("fn") || k == "ref") {
                e.rule = Some(id);
            }
            e
        })
        .collect()
}

/// E6101: the output's `Value` against `{"type": ["string"]}` with every function allowed; an error without a rule
/// becomes E6101 (the functions' own errors too: cfn-lint has not named them yet at this point).
fn value<'t>(id: &'static str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    // `instance.get(key)` on an output that is no mapping, `{condition: True}` with an unhashable condition: Python
    // raises, the `cfnLint` keyword of E6001 stops there and E6001 reports the exception (mutants lo/000106, 005387)
    if !inst.node.is_map() {
        return vec![raised(format!("'{}' object has no attribute 'get'", type_name(inst.node)))];
    }
    let Some(kv) = entry(inst.node, "Value") else { return Vec::new() };
    if !truthy(&py(&kv.1)) {
        return Vec::new();
    }
    if let Some((_, c)) = entry(inst.node, "Condition").filter(|c| !matches!(c.1.kind, Kind::Scalar { .. }) && truthy(&py(&c.1))) {
        return vec![raised(format!("unhashable type: '{}'", type_name(c)))];
    }
    // cfn-lint pins the output's own condition true; cfn-rs does not narrow the scenarios that way: silent then
    if entry(inst.node, "Condition").is_some_and(|c| truthy(&py(&c.1))) && has_if(&kv.1) {
        return Vec::new();
    }
    let schema = Json::Obj(vec![("type".to_string(), Json::Arr(vec![Json::Str("string".to_string())]))]);
    let c = Ctx { functions: crate::schema::FUNCTIONS.to_vec(), strict_types: false, ..ctx.clone() };
    // `validator.descend(value, path=key, property_path=key)`: the context path ends at `Value` (W6001 reads it)
    let errs = Validator::new(&schema, &crate::rules_schema::Registry).descend(Inst { node: &kv.1, ..inst }, &schema, &c, Some(Seg::Key(kv)), None, Some("Value"));
    errs.into_iter()
        .filter(|e| !e.unknown)
        .map(|mut e| {
            // the dynamic reference rules name their own errors before E6101 sees them (cfn-lint: `if err.rule is None`)
            if e.rule.is_none_or(|r| r.starts_with("E10") && !matches!(r, "E1031" | "E1030" | "E1050" | "E1027" | "E1051")) {
                e.rule = Some(id);
            }
            e
        })
        .collect()
}

/// An exception inside the `cfnLint` keyword of E6001.
fn raised<'t>(m: String) -> VError<'t> {
    let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&m)));
    e.keyword = Some("cfnLint".into());
    e.rule = Some("E6001");
    e
}

/// Python's type name of a template value (as `rules_resources::type_name`).
fn type_name(n: &Node) -> &'static str {
    match &n.kind {
        Kind::Seq(_) => "list_node",
        Kind::Map(_) => "dict_node",
        Kind::Scalar { .. } => match py(n) {
            Py::Str(_) => "str_node",
            Py::Bool(_) => "bool",
            Py::Int(_) | Py::BigInt(_) => "int",
            Py::Float(_) => "float",
            Py::None => "NoneType",
            Py::Date(..) => "datetime.date",
            Py::DateTime(_) => "datetime.datetime",
            _ => "object",
        },
    }
}

fn has_if(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| matches!(py(k), Py::Str(s) if s == "Fn::If") || has_if(v)) || n.items().iter().any(has_if)
}

/// E3692's messages, by the error's schema path.
fn multi_az<'t>(inst: Inst<'t>, mut e: VError<'t>) -> VError<'t> {
    let path: Vec<&str> = e.schema_path.iter().map(String::as_str).collect();
    let first = || match e.path.front() {
        Some(Seg::Key(kv)) => py(&kv.0).repr(),
        Some(Seg::Index(i)) => i.to_string(),
        None => "None".to_string(),
    };
    if path == ["then", "allOf", "0", "then", "required"] {
        let storage = match crate::rules_bulk::err_instance(inst, &e.path) {
            Py::Dict(items) => items.into_iter().find(|(k, _)| matches!(k, Py::Str(s) if s == "StorageType")).map_or(Py::None, |(_, v)| v),
            _ => Py::None,
        };
        e.message = format!("'Iops' is a required property when 'StorageType' is {}", storage.repr());
    } else if path == ["then", "allOf", "1", "then", "required"] {
        e.message = "Set 'Iops' or set 'StorageType' to 'gp3'; without either, RDS uses gp2 storage, which Multi-AZ DB clusters do not support".to_string();
    } else if e.keyword.as_deref() == Some("") {
        e.message = if path.starts_with(&["then", "then"]) {
            format!("{} is not allowed on a Multi-AZ DB cluster read replica (ReplicationSourceIdentifier is set)", first())
        } else {
            format!("Additional properties are not allowed {} when creating Multi-AZ cluster", first())
        };
    }
    e
}
