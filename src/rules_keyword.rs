//! Rules that cfn-lint attaches to a path of the template (`CfnLintKeyword`, and the small `CfnLintJsonSchema` rules
//! that carry their own schema). They are reached through the `cfnLint` keyword, like the resource rules: the schema
//! walk calls [`cfn_lint`] with the `cfn_path` it stands on (`Resources/*/DeletionPolicy`) and gets their errors back.
//!
//! What is not ported is left silent rather than guessed: a value whose `Fn::If` needs the condition solver
//! (W3045). A SAM template is checked as written with Globals folded in, as cfn-lint 1.61.0 does.
use crate::load::{Kind, Node};
use crate::rules_schema::{Registry, Setup, SchemaRule};
use crate::schema::{Ctx, FUNCTIONS, Inst, Json, Py, Seg, VError, Validator, is_novalue, parse_json, py};
use std::cell::RefCell;
use std::sync::OnceLock;

/// Rules this module reports: 0 extra on the fixtures, the public templates and the 11,921 mutants (cfn-lint 1.61.0).
pub const PROVEN: &[&str] = &["E3732", "E1150", "E1151", "E1152", "E1153", "E1154", "E1155", "E1156", "E1157", "E1158", "E1159", "E1160", "E1161", "E1162", "E1164", "E1165", "E2001", "E2533", "E3013", "E3023", "E3035", "E3036", "E3687", "W2531", "W2533", "W3002", "W3011", "W3045"];
/// Ported, reported only with `CFNRS_UNPROVEN` until they are exact on every yardstick, or when
/// `data/keyword-rules-gate.tsv` (written by `scripts/dump_keyword_rules.py gate`) has them `on`.
pub const UNPROVEN: &[&str] = &["E2002", "E3503", "E3673", "E3701", "E3060", "E3064", "E3053", "E3057", "E3697", "E3027", "E2531", "E3005", "E3038", "E3056", "E3066", "E3041", "E3061", "E3504", "E3700", "E3716", "W1011", "W2002", "W3010", "W3671", "W3698", "W3699", "W3700", "W3704", "W3705", "W3037", "W2511", "E3514", "I3510", "W3701", "W2506", "W3660", "W2530", "E3059", "E3702", "E3703", "W4001", "E3049"];

static GATE: &str = include_str!("../data/keyword-rules-gate.tsv");

/// The gated rules that are `on`: 0 extra on every yardstick when the gate was measured.
pub fn on() -> Vec<&'static str> {
    on_list().to_vec()
}

/// The gate file is read once: `reported` is asked for every keyword of every value.
fn on_list() -> &'static [&'static str] {
    static ON: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    ON.get_or_init(|| UNPROVEN.iter().copied().filter(|id| GATE.lines().any(|l| l.split('\t').take(2).eq([*id, "on"]))).collect())
}

pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (UNPROVEN.contains(&rule) && (crate::rules::unproven() || on_list().contains(&rule)))
}

thread_local! {
    /// Nothing to check: a setting the resource rules do not port either (same test as there).
    static OFF: RefCell<u8> = const { RefCell::new(0) };
}

/// What the rules of the second batch read from `validator.context` / `validator.cfn`, kept by [`prepare`].
#[derive(Default)]
struct Tpl {
    /// `has_serverless_transform`: the exact name in `ensure_list(Transform)`.
    sam: bool,
    cdk: bool,
    /// `context.resources` (name, type, has `Condition`), `None` when cfn-lint's context is not ported for it.
    resources: Option<Vec<(String, String, bool)>>,
    parameters: Option<Vec<(String, String)>>,
    regions: Option<Vec<String>>,
    /// `validator.cfn.graph`, built only for a template with a resource a graph rule reads (W3660, W2530, E3059).
    graph: Option<crate::graph::Graph>,
    /// W2530: the SAM functions whose `SnapStart` is reported (no `AutoPublishAlias`, nothing a function hides).
    snap_sam: Vec<String>,
    /// E3059: `Properties` of the subnets and CIDR blocks (`None`: none), in template order, when there is a VPC.
    vpc_parts: Vec<(String, Option<Node>)>,
    /// E3049: the task definitions and target groups (name, type, whole resource), when there is an ECS service.
    ecs_parts: Vec<(String, String, Node)>,
}

thread_local! {
    static TPL: RefCell<Tpl> = RefCell::new(Tpl::default());
}

/// Mappings of a section with a string `Type`, in template order (a later duplicate name replaces the earlier one);
/// `None` for a name that is not a string. (`Resource.__post_init__` means to drop a `Condition` that is not a
/// string but tests `Type` again: such a resource stays.)
fn typed(section: Option<&Node>) -> Option<Vec<(String, String, bool)>> {
    let Some(section) = section.filter(|s| s.is_map()) else { return Some(Vec::new()) };
    let mut out: Vec<(String, String, bool)> = Vec::new();
    for (k, v) in section.entries() {
        let name = str_of(k)?;
        out.retain(|(n, _, _)| *n != name);
        if let Some(t) = v.is_map().then(|| last(v, "Type")).flatten().and_then(|(_, t)| str_of(t)) {
            out.push((name, t, last(v, "Condition").is_some()));
        }
    }
    Some(out)
}

/// `key in instance` / `instance.get(key)` on a mapping: the last entry of that string key.
fn last<'a>(n: &'a Node, key: &str) -> Option<&'a (Node, Node)> {
    n.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key))
}

fn read_template(template: &Node) -> Tpl {
    let sam = template.get("Transform").is_some_and(|x| if x.is_seq() { x.items().iter().any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")) } else { x.as_str() == Some("AWS::Serverless-2016-10-31") });
    let res = template.get("Resources").filter(|r| r.is_map());
    let cdk = res.is_some_and(|r| {
        r.entries().iter().any(|(k, v)| {
            v.is_map() && (last(v, "Type").and_then(|(_, t)| str_of(t)).as_deref() == Some("AWS::CDK::Metadata") || crate::load::py_str(k) == "CDKMetadata" || last(v, "Metadata").is_some_and(|(_, m)| m.is_map() && last(m, "aws:cdk:path").is_some()))
        })
    });
    // a resource that is not a mapping is left out of `context.resources` (E3005 still names the others)
    let resources = typed(res);
    let parameters = typed(template.get("Parameters")).map(|p| p.into_iter().map(|(n, t, _)| (n, t)).collect());
    let config = template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config"));
    let regions = match config.and_then(|c| c.get("regions")) {
        None => Some(vec!["us-east-1".to_string()]),
        Some(_) => None,
    };
    const GRAPH_TYPES: [&str; 4] = ["AWS::ApiGateway::RestApi", "AWS::Lambda::Function", "AWS::EC2::VPC", "AWS::Serverless::Function"];
    let graph = resources.as_ref().is_some_and(|r| r.iter().any(|(_, t, _)| GRAPH_TYPES.contains(&t.as_str()))).then(|| crate::graph::Graph::build(template)).flatten();
    let snap_sam = res.filter(|r| crate::schema::is_function(&Inst::of(r)).is_none()).map(|r| {
        let mut names: Vec<String> = Vec::new();
        for (k, v) in r.entries() {
            let Some(name) = str_of(k) else { continue };
            names.retain(|n| *n != name);
            let props = v.is_map().then(|| last(v, "Properties").map(|(_, p)| p)).flatten();
            let fine = |n: &Node| n.is_map() && crate::schema::is_function(&Inst::of(n)).is_none();
            let report = fine(v) && props.is_none_or(|p| fine(p) && last(p, "AutoPublishAlias").is_none_or(|(_, a)| matches!(py(a), Py::None)));
            if report {
                names.push(name);
            }
        }
        names
    }).unwrap_or_default();
    let has_vpc = resources.as_ref().is_some_and(|r| r.iter().any(|(_, t, _)| t == "AWS::EC2::VPC"));
    let vpc_parts = res.filter(|_| has_vpc).map(|r| {
        r.entries().iter().filter(|(_, v)| v.is_map() && last(v, "Type").and_then(|(_, t)| str_of(t)).is_some_and(|t| t == "AWS::EC2::Subnet" || t == "AWS::EC2::VPCCidrBlock")).filter_map(|(k, v)| Some((str_of(k)?, last(v, "Properties").map(|(_, p)| p.clone())))).collect()
    }).unwrap_or_default();
    let has_service = resources.as_ref().is_some_and(|r| r.iter().any(|(_, t, _)| t == "AWS::ECS::Service"));
    let ecs_parts = res.filter(|_| has_service).map(|r| {
        r.entries().iter().filter_map(|(k, v)| {
            let ty = v.is_map().then(|| last(v, "Type")).flatten().and_then(|(_, t)| str_of(t))?;
            (ty == "AWS::ECS::TaskDefinition" || ty == "AWS::ElasticLoadBalancingV2::TargetGroup").then(|| Some((str_of(k)?, ty, v.clone()))).flatten()
        }).collect()
    }).unwrap_or_default();
    Tpl { sam, cdk, resources, parameters, regions, graph, snap_sam, vpc_parts, ecs_parts }
}

fn has_key(n: &Node, key: &str) -> bool {
    n.entries().iter().any(|(k, v)| matches!(&k.kind, Kind::Scalar { value, plain: true } if value == key) || has_key(v, key)) || n.items().iter().any(|v| has_key(v, key))
}

/// Read what the rules need from the whole template. Called once per template, before E1001 walks it.
pub fn prepare(template: &Node) {
    // `configure_rules` that this build applies (E3012 strict, E3031 exceptions, E1001 sections) leaves the rules on
    let other = has_key(template, "<<") || crate::providers::rule_config_unported();
    OFF.with(|o| *o.borrow_mut() = u8::from(other));
    TPL.with(|t| *t.borrow_mut() = read_template(template));
    OUTPUTS.with(|o| o.borrow_mut().clear());
    SEEN.with(|o| o.borrow_mut().clear());
}

fn str_of(n: &Node) -> Option<String> {
    match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        _ => None,
    }
}

/// cfn-lint's runner drops a match at `Resources/<name>/...` when that resource lists the rule in its own
/// `Metadata: cfn-lint: config: ignore_checks`, unless a template `mandatory_checks` prefix keeps it.
pub fn suppressed(_template: &Node, rule: &str, path: &[Seg]) -> bool {
    if !UNPROVEN.contains(&rule) && !PROVEN.contains(&rule) {
        return false;
    }
    crate::rules_resources::ignored_by_resource(rule, path)
}

fn json(cell: &'static OnceLock<Json>, text: &str) -> &'static Json {
    cell.get_or_init(|| parse_json(text).expect("embedded schema"))
}

// ---------------------------------------------------------------------------------------------------------------------
// W2531, E2533: Lambda runtimes that reached the end of their life
// ---------------------------------------------------------------------------------------------------------------------

/// `datetime.today()` as a date `YYYY-MM-DD` (UTC; `CFNRS_TODAY` pins it, for tests and reproducible runs).
fn today() -> String {
    if let Ok(d) = std::env::var("CFNRS_TODAY") {
        return d;
    }
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// One row of `LmbdRuntimeLifecycle.json`: runtime, deprecated, create-block, update-block, successor (empty = null).
fn runtime(name: &str) -> Option<[&'static str; 4]> {
    include_str!("../data/lambda-runtimes.tsv").lines().find_map(|l| {
        let mut f = l.split('\t');
        (f.next()? == name).then(|| [f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or("")])
    })
}

fn deprecated_message(runtime: &str, [deprecated, create, update, successor]: [&str; 4]) -> String {
    let r = |s: &str| crate::load::py_repr(s);
    let blocks = match (create.is_empty(), update.is_empty()) {
        (false, false) => format!("Creation was disabled on {} and update on {}.", r(create), r(update)),
        (false, true) => format!("Creation was disabled on {} and update blocking is not yet scheduled.", r(create)),
        (true, false) => format!("Creation blocking is not yet scheduled and update was disabled on {}.", r(update)),
        (true, true) => "Creation and update blocking are not yet scheduled.".to_string(),
    };
    let successor = if successor.is_empty() { "None".to_string() } else { r(successor) };
    format!("Runtime {} was deprecated on {}. {blocks} Please consider updating to {successor}", r(runtime), r(deprecated))
}

/// W2531 (`update` false: still updatable) and E2533 (`update` true: the update is blocked).
fn lifecycle<'t>(inst: Inst<'t>, update: bool) -> Vec<VError<'t>> {
    let Some(name) = inst.as_str() else { return Vec::new() };
    let Some(row) = runtime(name) else { return Vec::new() };
    if due(row, update, &today()) { vec![VError::new(deprecated_message(name, row))] } else { Vec::new() }
}

/// The two rules' tests on a date `now`: E2533 once the update is blocked, W2531 from the deprecation until a block.
fn due([deprecated, create, upd, _]: [&str; 4], update: bool, now: &str) -> bool {
    if update { !upd.is_empty() && upd <= now } else { deprecated <= now && (create.is_empty() || create > now) && (upd.is_empty() || upd > now) }
}

// ---------------------------------------------------------------------------------------------------------------------
// W3002: templated properties
// ---------------------------------------------------------------------------------------------------------------------

/// cfn-lint's `TEMPLATED_PROPERTY_CFN_PATHS`.
const TEMPLATED: [&str; 12] = [
    "Resources/AWS::ApiGateway::RestApi/Properties/BodyS3Location",
    "Resources/AWS::Lambda::Function/Properties/Code",
    "Resources/AWS::Lambda::LayerVersion/Properties/Content",
    "Resources/AWS::ElasticBeanstalk::ApplicationVersion/Properties/SourceBundle",
    "Resources/AWS::StepFunctions::StateMachine/Properties/DefinitionS3Location",
    "Resources/AWS::AppSync::GraphQLSchema/Properties/DefinitionS3Location",
    "Resources/AWS::AppSync::Resolver/Properties/RequestMappingTemplateS3Location",
    "Resources/AWS::AppSync::Resolver/Properties/ResponseMappingTemplateS3Location",
    "Resources/AWS::AppSync::FunctionConfiguration/Properties/RequestMappingTemplateS3Location",
    "Resources/AWS::AppSync::FunctionConfiguration/Properties/ResponseMappingTemplateS3Location",
    "Resources/AWS::CloudFormation::Stack/Properties/TemplateURL",
    "Resources/AWS::CodeCommit::Repository/Properties/Code/S3",
];

fn w3002<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    // cfn-lint 1.64: `if validator.cfn.has_serverless_transform(): return`
    if crate::rules_bulk2::serverless() {
        return Vec::new();
    }
    let Some(s) = inst.as_str() else { return Vec::new() };
    if matches!(ctx.path.last(), Some(Seg::Key((k, _))) if str_of(k).is_some_and(|k| FUNCTIONS.contains(&k.as_str()))) {
        return Vec::new();
    }
    if s.starts_with("s3://") || s.starts_with("https://") {
        return Vec::new();
    }
    vec![VError::new("This code may only work with 'package' cli command")]
}

// ---------------------------------------------------------------------------------------------------------------------
// W3045: S3 AccessControl
// ---------------------------------------------------------------------------------------------------------------------

/// Python truthiness of a value after `get_value_from_scenario` with no scenario: `{"Ref": "AWS::NoValue"}` and
/// null are gone, a list loses its such items.
fn truthy(n: &Node) -> bool {
    match &n.kind {
        Kind::Seq(items) => items.iter().any(|v| !is_novalue(v) && !matches!(py(v), Py::None)),
        Kind::Map(m) => !m.is_empty() && !is_novalue(n),
        Kind::Scalar { .. } => match py(n) {
            Py::None => false,
            Py::Str(s) => !s.is_empty(),
            Py::Bool(b) => b,
            Py::Int(i) => i != 0,
            Py::Float(f) => f != 0.0,
            _ => true,
        },
    }
}

/// Whether the value holds an `Fn::If` that cfn-lint would play out with the condition solver (not ported).
fn has_if(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| str_of(k).as_deref() == Some("Fn::If") || has_if(v)) || n.items().iter().any(has_if)
}

fn w3045<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() {
        return Vec::new();
    }
    let Some(entry) = inst.node.entries().iter().rev().find(|(k, _)| str_of(k).as_deref() == Some("AccessControl")) else { return Vec::new() };
    // `get_object_without_conditions(instance, ["AccessControl"])`: one scenario with a value is enough (the lines of
    // the others are identical); silent where the conditions are not followed
    let set = if has_if(&entry.1) {
        let only = Node { kind: Kind::Map(vec![(entry.0.clone(), entry.1.clone())]), start: inst.node.start, end: inst.node.end };
        crate::resolve::conditions_root()
            .and_then(|root| crate::rules_e3019::objects_of(&root, &only))
            .is_some_and(|objects| objects.iter().filter_map(|o| o.get("AccessControl")).any(truthy))
    } else {
        truthy(&entry.1)
    };
    if !set {
        return Vec::new();
    }
    let mut e = VError::new("'AccessControl' is a legacy property. Consider using 'AWS::S3::BucketPolicy' instead");
    e.path.push_back(Seg::Key(entry));
    vec![e]
}

// ---------------------------------------------------------------------------------------------------------------------
// E3013: CloudFront aliases
// ---------------------------------------------------------------------------------------------------------------------

fn e3013<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static DYN: OnceLock<crate::pyre::Regex> = OnceLock::new();
    static A: OnceLock<Json> = OnceLock::new();
    static B: OnceLock<Json> = OnceLock::new();
    let Some(s) = inst.as_str() else { return Vec::new() };
    if DYN.get_or_init(|| crate::pyre::Regex::new("^.*{{(resolve:.+)}}.*$").expect("pattern")).search(s) {
        return Vec::new();
    }
    let a = json(&A, r#"{"pattern":"^(?!.*(?:\\.\\*\\.)).*"}"#);
    let b = json(&B, r#"{"pattern":"^(?:[a-z0-9\\*](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"}"#);
    [a, b]
        .into_iter()
        .flat_map(|schema| Validator::new(schema, &Registry).iter_errors(inst, schema, ctx))
        .filter(|e| !e.unknown)
        .map(|mut e| {
            e.rule = Some("E3013");
            e
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// E3035, E3036: DeletionPolicy and UpdateReplacePolicy values
// ---------------------------------------------------------------------------------------------------------------------

const SNAPSHOT_TYPES: [&str; 8] = [
    "AWS::DocDB::DBCluster",
    "AWS::EC2::Volume",
    "AWS::ElastiCache::CacheCluster",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::Neptune::DBCluster",
    "AWS::RDS::DBCluster",
    "AWS::RDS::DBInstance",
    "AWS::Redshift::Cluster",
];

fn policy<'t>(id: &'static str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: [OnceLock<Json>; 4] = [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];
    // `context.resources[name]` raises a KeyError for a resource that has no string `Type`: the keyword stops there
    let snapshot = match ctx.path.get(1) {
        Some(Seg::Key((k, v))) => match str_of(k) {
            Some(name) => match v.is_map().then(|| v.get("Type").and_then(str_of)).flatten() {
                Some(t) => SNAPSHOT_TYPES.contains(&t.as_str()),
                None => {
                    let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&crate::load::py_repr(&name))));
                    e.keyword = Some("cfnLint".into());
                    return vec![e];
                }
            },
            None => false,
        },
        _ => false,
    };
    let delete = id == "E3035";
    let schema = json(&S[usize::from(delete) * 2 + usize::from(snapshot)], &format!(
        r#"{{"type":"string","enum":["Delete","Retain"{}{}]}}"#,
        if delete { r#","RetainExceptOnCreate""# } else { "" },
        if snapshot { r#","Snapshot""# } else { "" }
    ));
    let c = Ctx { functions: vec!["Fn::Sub", "Fn::Select", "Fn::FindInMap", "Fn::If", "Ref"], ..ctx.clone() };
    Validator::new(schema, &Registry)
        .iter_errors(inst, schema, &c)
        .into_iter()
        .filter(|e| !e.unknown)
        .map(|e| clean_error(e, id))
        .collect()
}

/// `BaseJsonSchema._clean_error` with no `rule_set` (CfnLintJsonSchema `_iter_errors`, all matches): an error with no rule
/// takes this one unless its keyword is a function's (`fn_*`, `ref`), down through its context, so the lines under an
/// `Fn::Sub` error (E1019) are E3035's, not the resource rule's.
fn clean_error<'t>(mut e: VError<'t>, id: &'static str) -> VError<'t> {
    if e.rule.is_none() && !e.keyword.as_deref().is_some_and(|k| k.starts_with("fn") || k == "ref") {
        e.rule = Some(id);
    }
    e.context = e.context.into_iter().map(|c| clean_error(c, id)).collect();
    e
}

// ---------------------------------------------------------------------------------------------------------------------
// Rules that run a schema of their own: W3011, E3023, E3687, E2001
// ---------------------------------------------------------------------------------------------------------------------

macro_rules! rule {
    ($id:literal, $short:literal, $all:literal, $setup:expr, $rule_set:expr) => {
        SchemaRule { id: $id, shortdesc: $short, keywords: &[], schema: "", rule_set: $rule_set, all_matches: $all, setup: $setup }
    };
}

fn run<'t>(rule: &SchemaRule, cell: &'static OnceLock<Json>, text: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    rule.validate(json(cell, text), inst, ctx)
}

fn w3011<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    let t = inst.node.get("Type").and_then(str_of);
    if matches!(t.as_deref(), Some("AWS::Lambda::Version" | "AWS::Lambda::LayerVersion")) {
        return Vec::new();
    }
    let rule = rule!("W3011", "", false, Setup::Standard, &[]);
    let mut out = run(&rule, &S, include_str!("../data/schemas/other/resources/update_policy_delete.json"), inst, ctx);
    for e in &mut out {
        e.message = "Both 'UpdateReplacePolicy' and 'DeletionPolicy' are needed to protect resource from deletion".into();
    }
    out
}


fn e3023<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    let rule = rule!("E3023", "", true, Setup::Standard, &[]);
    // `format: ipv4` / `ipv6` of the record schemas run in the schema itself (src/formats.rs), at the positions cfn-lint
    // gives after a null item (lot 211 lo/024107)
    run(&rule, &S, include_str!("../data/schemas/extensions/aws_route53_recordset/recordset_pattern.json"), inst, ctx)
}

fn e3687<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    let rule = rule!("E3687", "", false, Setup::Standard, &[]);
    let mut out = run(&rule, &S, include_str!("../data/schemas/extensions/aws_ec2_securitygroup/protocols_and_port_ranges_include.json"), inst, ctx);
    let protocol = inst.node.entries().iter().rev().find(|(k, _)| str_of(k).as_deref() == Some("IpProtocol")).map_or_else(|| "None".to_string(), |(_, v)| py(v).repr());
    for e in &mut out {
        e.message = format!("['FromPort', 'ToPort'] are required properties when using 'IpProtocol' value {protocol}");
    }
    out
}

fn e2001<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    let rule = rule!(
        "E2001",
        "",
        true,
        Setup::Lenient,
        &[("propertyNames", "E2011"), ("maxLength", "E2011"), ("maxProperties", "E2010"), ("minProperties", "E2010"), ("pattern", "E2003"), ("enum", "E2002")]
    );
    let mut out = run(&rule, &S, include_str!("../data/schemas/other/parameters/configuration.json"), inst, ctx);
    for e in &mut out {
        // the enum of the property names is E2001's own
        if e.schema_path.iter().any(|s| s == "propertyNames") && e.schema_path.iter().any(|s| s == "enum") {
            e.rule = Some("E2001");
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// W2533: a zip deployment without Handler or Runtime (a `match` rule on the whole template, not on a path)
// ---------------------------------------------------------------------------------------------------------------------

/// An `Fn::If` of the shape `get_conditions_from_property` finds (cfn-lint then plays the conditions out: not ported).
fn conditional(n: &Node) -> bool {
    match &n.kind {
        Kind::Seq(items) => items.iter().any(conditional),
        Kind::Map(m) => m.len() == 1 && str_of(&m[0].0).as_deref() == Some("Fn::If") && m[0].1.is_seq() && m[0].1.items().len() == 3 && str_of(&m[0].1.items()[0]).is_some(),
        Kind::Scalar { .. } => false,
    }
}

pub fn w2533(t: &Node, out: &mut Vec<crate::rules::Finding>) {
    if !reported("W2533") || OFF.with(|o| *o.borrow()) != 0 {
        return;
    }
    let Some(resources) = t.entry("Resources").filter(|r| r.1.is_map()) else { return };
    for entry in resources.1.entries() {
        let (key, resource) = entry;
        let sam = match resource.get("Type").and_then(str_of).as_deref() {
            _ if !resource.is_map() => continue,
            Some("AWS::Lambda::Function") => false,
            Some("AWS::Serverless::Function") => true,
            _ => continue,
        };
        // `get_object_without_conditions` gives no object for `Properties: {Ref: AWS::NoValue}`
        let Some(props) = resource.get("Properties").filter(|p| p.is_map() && !is_novalue(p)) else { continue };
        let prop = |k: &str| props.entries().iter().rev().find(|(n, _)| str_of(n).as_deref() == Some(k));
        let keys: &[&str] = if sam { &["PackageType", "CodeUri", "InlineCode", "ImageUri", "Handler", "Runtime"] } else { &["PackageType", "Code", "Handler", "Runtime"] };
        if keys.iter().any(|k| prop(k).is_some_and(|(_, v)| conditional(v))) {
            continue;
        }
        // the value as the scenario-less object keeps it: null and {"Ref": "AWS::NoValue"} are gone
        let value = |k: &str| prop(k).map(|(_, v)| v).filter(|v| !matches!(py(v), Py::None) && !is_novalue(v));
        let package = value("PackageType").and_then(str_of);
        let zip_at = if sam {
            // SAM functions are zip unless PackageType says Image, or ImageUri is set without a PackageType
            match package.as_deref() {
                Some("Image") => continue,
                Some("Zip") => "PackageType",
                _ if value("ImageUri").is_some() => continue,
                _ if value("CodeUri").is_some() => "CodeUri",
                _ if value("InlineCode").is_some() => "InlineCode",
                _ => "Properties",
            }
        } else if package.as_deref() == Some("Zip") {
            "PackageType"
        } else if value("Code").is_some_and(|c| c.is_map() && ["ZipFile", "S3Key"].iter().any(|k| c.entries().iter().rev().find(|(n, _)| str_of(n).as_deref() == Some(k)).is_some_and(|(_, v)| truthy(v)))) {
            "Code"
        } else {
            continue;
        };
        let missing: Vec<String> = ["Handler", "Runtime"].iter().filter(|k| value(k).is_none()).map(|k| format!("'{k}'")).collect();
        if missing.is_empty() {
            continue;
        }
        // `Properties` that only SAM Globals made has no place in the text: the match falls back to the resource name
        let at = if zip_at == "Properties" { resource.entries().iter().rev().find(|(n, _)| str_of(n).as_deref() == Some("Properties")).map(|(k, _)| k).filter(|k| k.start != k.end) } else { prop(zip_at).map(|(k, _)| k) }.unwrap_or(key);
        if suppressed(t, "W2533", &[Seg::Key(resources), Seg::Key(entry)]) {
            continue;
        }
        let message = format!("Properties [{}] missing for zip file deployment at Resources/{}/Properties", missing.join(", "), str_of(key).unwrap_or_else(|| crate::load::py_str(key)));
        let mut path = vec!["Resources".into(), crate::rules::seg_key(key), "Properties".into()];
        if zip_at != "Properties" {
            path.push(zip_at.into());
        }
        out.push(crate::rules::Finding { path: Some(path), parent: None, rule: "W2533", message, start: at.start, end: at.end });
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The second batch (nhanh 35): rules grouped by the shape of their `validate`, one function per shape, the rule's
// own values passed in as data. Reported per `data/keyword-rules-gate.tsv`.
// ---------------------------------------------------------------------------------------------------------------------

fn err<'t>(message: String, at: Option<&'t (Node, Node)>) -> Vec<VError<'t>> {
    let mut e = VError::new(message);
    if let Some(entry) = at {
        e.path.push_back(Seg::Key(entry));
    }
    vec![e]
}

fn repr(s: &str) -> String {
    crate::load::py_repr(s)
}

/// Shape "a mapping holds `when` and `ignored`": the value of `ignored` has no effect (W3698, W3704).
/// W3698 (cfn-lint 1.63 `VirtualNameEphemeral`, only on `AWS::EC2::Instance` and launch templates): of `Ebs`,
/// `VirtualName` and `NoDevice` EC2 uses the first a mapping gives; each later one is "ignored when" the first. The
/// condition scenarios of an `Fn::If` value are not ported (silent).
fn w3698<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    const PRECEDENCE: [&str; 3] = ["Ebs", "VirtualName", "NoDevice"];
    if !inst.is_map() {
        return Vec::new();
    }
    // a null value is dropped by `evolve_from_instance` (cfn-lint 1.63, PC lot 205 lo/021903 `"Ebs": null`)
    let present: Vec<(&str, &'t (Node, Node))> = PRECEDENCE.iter().filter_map(|k| last(inst.node, k).filter(|(_, v)| !matches!(py(v), Py::None)).map(|e| (*k, e))).collect();
    // a key is in every scenario unless an `Fn::If` branch can drop it (`AWS::NoValue`, null): those are not ported
    fn may_vanish(v: &Node) -> bool {
        if matches!(py(v), Py::None) {
            return true;
        }
        match v.entries() {
            [(k, r)] if k.as_str() == Some("Ref") => r.as_str() == Some("AWS::NoValue"),
            [(k, args)] if k.as_str() == Some("Fn::If") => !args.is_seq() || args.items().len() != 3 || args.items()[1..].iter().any(may_vanish),
            _ => false,
        }
    }
    if present.iter().any(|(_, (_, v))| v.entries().iter().any(|(k, _)| k.as_str() == Some("Fn::If")) && may_vanish(v)) {
        return Vec::new();
    }
    let Some((first, _)) = present.first() else { return Vec::new() };
    present.iter().skip(1).flat_map(|(k, at)| err(format!("'{k}' is ignored when '{first}' is specified"), Some(*at))).collect()
}

fn both<'t>(inst: Inst<'t>, when: &str, ignored: &'static str, message: &str) -> Vec<VError<'t>> {
    match (inst.is_map(), last(inst.node, when), last(inst.node, ignored)) {
        (true, Some(_), Some(at)) => err(message.to_string(), Some(at)),
        _ => Vec::new(),
    }
}

/// Shape "a string property of the mapping decides whether `ignored` is ignored" (W3671, W3699): `hit` gets the
/// lower-cased value.
fn ignored_by<'t>(inst: Inst<'t>, by: &str, ignored: &str, hit: fn(&str) -> bool) -> Vec<VError<'t>> {
    if !inst.is_map() {
        return Vec::new();
    }
    let Some(Py::Str(value)) = last(inst.node, by).map(|(_, v)| py(v)) else { return Vec::new() };
    match last(inst.node, ignored) {
        Some(at) if hit(&value.to_lowercase()) => err(format!("{} is ignored when {} is {}", repr(ignored), repr(by), repr(&value)), Some(at)),
        _ => Vec::new(),
    }
}

/// Shape "the string value fails a test": `message` gets the value.
fn string<'t>(inst: Inst<'t>, bad: impl Fn(&str) -> bool, message: impl Fn(&str) -> String) -> Vec<VError<'t>> {
    match inst.as_str() {
        Some(s) if bad(s) => err(message(s), None),
        _ => Vec::new(),
    }
}

/// `sorted(VALID_PARAMETER_TYPES)`.
const PARAMETER_TYPES: [&str; 50] = [
    "AWS::EC2::AvailabilityZone::Name", "AWS::EC2::Image::Id", "AWS::EC2::Instance::Id", "AWS::EC2::KeyPair::KeyName", "AWS::EC2::SecurityGroup::GroupName", "AWS::EC2::SecurityGroup::Id", "AWS::EC2::Subnet::Id", "AWS::EC2::VPC::Id", "AWS::EC2::Volume::Id", "AWS::Route53::HostedZone::Id", "AWS::SSM::Parameter::Name",
    "AWS::SSM::Parameter::Value<AWS::EC2::AvailabilityZone::Name>", "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>", "AWS::SSM::Parameter::Value<AWS::EC2::Instance::Id>", "AWS::SSM::Parameter::Value<AWS::EC2::KeyPair::KeyName>", "AWS::SSM::Parameter::Value<AWS::EC2::SecurityGroup::GroupName>", "AWS::SSM::Parameter::Value<AWS::EC2::SecurityGroup::Id>", "AWS::SSM::Parameter::Value<AWS::EC2::Subnet::Id>", "AWS::SSM::Parameter::Value<AWS::EC2::VPC::Id>", "AWS::SSM::Parameter::Value<AWS::EC2::Volume::Id>", "AWS::SSM::Parameter::Value<AWS::Route53::HostedZone::Id>", "AWS::SSM::Parameter::Value<AWS::SSM::Parameter::Name>",
    "AWS::SSM::Parameter::Value<CommaDelimitedList>", "AWS::SSM::Parameter::Value<List<AWS::EC2::AvailabilityZone::Name>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::Image::Id>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::Instance::Id>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::SecurityGroup::GroupName>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::SecurityGroup::Id>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::Subnet::Id>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::VPC::Id>>", "AWS::SSM::Parameter::Value<List<AWS::EC2::Volume::Id>>", "AWS::SSM::Parameter::Value<List<AWS::Route53::HostedZone::Id>>", "AWS::SSM::Parameter::Value<List<Number>>", "AWS::SSM::Parameter::Value<List<String>>", "AWS::SSM::Parameter::Value<Number>", "AWS::SSM::Parameter::Value<String>",
    "CommaDelimitedList", "List<AWS::EC2::AvailabilityZone::Name>", "List<AWS::EC2::Image::Id>", "List<AWS::EC2::Instance::Id>", "List<AWS::EC2::SecurityGroup::GroupName>", "List<AWS::EC2::SecurityGroup::Id>", "List<AWS::EC2::Subnet::Id>", "List<AWS::EC2::VPC::Id>", "List<AWS::EC2::Volume::Id>", "List<AWS::Route53::HostedZone::Id>", "List<Number>", "List<String>", "Number", "String",
];

fn loose_type(t: &str) -> bool {
    t.starts_with("AWS::SSM::Parameter::Value<") || t.starts_with("List<")
}

/// The keys of the path the keyword stands on (`validator.context.path.path`).
fn path_keys<'a>(ctx: &'a Ctx) -> impl Iterator<Item = String> + 'a {
    ctx.path.iter().filter_map(|s| match s {
        Seg::Key((k, _)) => str_of(k),
        Seg::Index(_) => None,
    })
}

/// E3005: `DependsOn` names a resource of the template (other than itself) that exists whenever the resource does
/// (`is_resource_available`, through the ported solver).
fn e3005<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(name) = inst.as_str() else { return Vec::new() };
    TPL.with(|t| {
        let t = t.borrow();
        let Some(all) = &t.resources else { return Vec::new() };
        if all.iter().any(|(m, ty, _)| (ty.ends_with("::MODULE") || ty.starts_with("AWS::Serverless::")) && name.starts_with(m.as_str()) && name != m) {
            return Vec::new();
        }
        let mut names: Vec<&str> = all.iter().map(|(n, _, _)| n.as_str()).collect();
        let own = match ctx.path.get(1) {
            Some(Seg::Key((k, _))) => str_of(k),
            _ => None,
        };
        if let Some(i) = own.as_deref().and_then(|o| names.iter().position(|n| *n == o)) {
            names.remove(i);
        }
        if !names.contains(&name) {
            // with the serverless transform `context.resources` also holds what SAM would generate (roles, stages…)
            let mut names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            if t.sam && all.iter().any(|(_, ty, _)| ty.starts_with("AWS::Serverless::")) {
                let Some(mut ctx_names) = crate::fn_schema::context_resources() else { return Vec::new() };
                if let Some(i) = own.as_deref().and_then(|o| ctx_names.iter().position(|n| n == o)) {
                    ctx_names.remove(i);
                }
                if ctx_names.iter().any(|n| n == name) {
                    return Vec::new();
                }
                names = ctx_names;
            }
            let list = names.iter().map(|n| repr(n)).collect::<Vec<_>>().join(", ");
            return err(format!("{} is not one of [{list}]", repr(name)), None);
        }
        match unavailable(name, ctx) {
            Some(when) if !when.is_empty() => {
                let text = when.iter().map(|(c, b)| format!("when condition {} is {}", repr(c), if *b { "True" } else { "False" })).collect::<Vec<_>>().join(" and ");
                err(format!("{} will not exist {text}", repr(name)), None)
            }
            _ => Vec::new(),
        }
    })
}

/// cfn-lint's `is_resource_available` for a `DependsOn` target: the one scenario (sorted by condition name) in which
/// it does not exist; `None` where the solver is not ported (silent).
fn unavailable(target: &str, ctx: &Ctx) -> Option<Vec<(String, bool)>> {
    let (Some(Seg::Key(section)), Some(Seg::Key(own))) = (ctx.path.first(), ctx.path.get(1)) else { return None };
    let cond = |n: &Node| n.is_map().then(|| last(n, "Condition")).flatten().and_then(|(_, c)| str_of(c));
    let Some(rc) = last(&section.1, target).and_then(|(_, r)| cond(r)) else { return Some(Vec::new()) };
    // cfn-lint 1.64: an empty `Condition` creates the resource (and gates nothing on the path)
    if rc.is_empty() {
        return Some(Vec::new());
    }
    if ctx.path.iter().any(|p| p.is("Fn::If")) {
        return None;
    }
    if crate::conditions::always_true(&rc)? {
        return Some(Vec::new());
    }
    let Some(sc) = cond(&own.1).filter(|c| !c.is_empty()) else { return Some(vec![(rc, false)]) };
    if sc == rc || crate::conditions::implies(&[(sc.clone(), true)], &rc)? {
        return Some(Vec::new());
    }
    let mut out = vec![(rc, false), (sc, true)];
    out.sort();
    Some(out)
}

/// E3503: `ValidationDomain` is `DomainName` or a superdomain of it. Under `Fn::If` cfn-lint plays the conditions out
/// (`get_object_without_conditions`): silent.
fn e3503<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() || has_if(inst.node) {
        return Vec::new();
    }
    let (Some(name_at), Some(zone_at)) = (last(inst.node, "DomainName"), last(inst.node, "ValidationDomain")) else { return Vec::new() };
    let (Py::Str(name), Py::Str(zone)) = (py(&name_at.1), py(&zone_at.1)) else { return Vec::new() };
    if name == zone || name.ends_with(&format!(".{zone}")) {
        return Vec::new();
    }
    err(format!("{} must be a superdomain of {}", repr(&zone), repr(&name)), Some(name_at))
}

/// `get_value_from_path` without `Fn::If` (callers stay silent on one): `None` is Python's `None`.
fn value_at<'a>(node: Option<&'a Node>, path: &[&str]) -> Vec<Option<&'a Node>> {
    let node = node.filter(|n| !matches!(py(n), Py::None));
    if let Some(n) = node.filter(|n| crate::schema::is_function(&Inst::of(n)).is_some()) {
        return if is_novalue(n) { vec![None] } else if path.is_empty() { vec![Some(n)] } else { Vec::new() };
    }
    match (path.split_first(), node) {
        (None, _) => vec![node],
        (Some((&"*", rest)), Some(n)) if n.is_seq() => n.items().iter().flat_map(|v| value_at(Some(v), rest)).collect(),
        (Some((key, rest)), Some(n)) if n.is_map() => value_at(last(n, key).map(|(_, v)| v), rest),
        _ => vec![None],
    }
}

/// Where `get_value_from_path` stands: `context.path.path` and the conditions pinned (`context.conditions.status`).
#[derive(Clone)]
struct Place {
    path: Vec<crate::rules::PathSeg>,
    pins: Vec<(String, bool)>,
}

impl Place {
    fn of(ctx: &Ctx) -> Option<Self> {
        let pins = crate::rules_resources::context_pins(ctx, &crate::rules_resources::conditions()?)?.all;
        Some(Place { path: ctx.path.iter().map(crate::rules_schema::path_seg).collect(), pins })
    }

    fn down(&self, step: impl Into<crate::rules::PathSeg>) -> Self {
        let mut p = self.clone();
        p.path.push(step.into());
        p
    }

    /// `context.conditions.evolve`: `Some(None)` where it raises `Unsatisfiable`, `None` where that is not known.
    fn evolve(&self, status: &[(String, bool)]) -> Option<Option<Self>> {
        let known = crate::rules_resources::conditions()?;
        let mut p = self.clone();
        for (c, v) in status.iter().filter(|(c, _)| known.contains(c)) {
            match p.pins.iter().find(|(n, _)| n == c) {
                Some((_, now)) if now != v => return Some(None),
                Some(_) => {}
                None => p.pins.push((c.clone(), *v)),
            }
        }
        if p.pins.len() > self.pins.len() && !crate::rules_resources::satisfiable(&p.pins)? {
            return Some(None);
        }
        Some(Some(p))
    }

    /// The place as a `path_override`.
    fn segs(&self) -> Box<[Seg<'static>]> {
        self.path.iter().map(|s| match s {
            crate::rules::PathSeg::Num(i) => Seg::Index(i.parse().unwrap_or_default()),
            crate::rules::PathSeg::Key(k) => key_seg(k),
            _ => key_seg(""),
        }).collect()
    }
}

/// `get_value_from_path`: every value with its place, each `Fn::If` branch under its condition ([`value_at`] is the same
/// without them); `None` where the conditions are not followed.
fn values_at<'a>(node: Option<&'a Node>, path: &[&str], at: &Place) -> Option<Vec<(Option<&'a Node>, Place)>> {
    let node = node.filter(|n| !matches!(py(n), Py::None));
    let one = |v| Some(vec![(v, at.clone())]);
    if let Some((f, arg)) = node.and_then(|n| crate::schema::is_function(&Inst::of(n))) {
        if f == "Fn::If" {
            let ([c, _, _], true) = (arg.items(), arg.is_seq()) else { return Some(Vec::new()) };
            let c = str_of(c)?;
            let mut out = Vec::new();
            for (i, holds) in [(1, true), (2, false)] {
                if let Some(p) = at.evolve(&[(c.clone(), holds)])? {
                    out.extend(values_at(arg.items().get(i), path, &p.down("Fn::If").down(i))?);
                }
            }
            return Some(out);
        }
        return if node.is_some_and(is_novalue) { Some(vec![(None, at.down("Ref"))]) } else if path.is_empty() { one(node) } else { Some(Vec::new()) };
    }
    match (path.split_first(), node) {
        (None, _) => one(node),
        (Some((&"*", rest)), Some(n)) if n.is_seq() => {
            let all: Option<Vec<_>> = n.items().iter().enumerate().map(|(i, v)| values_at(Some(v), rest, &at.down(i))).collect();
            all.map(|v| v.into_iter().flatten().collect())
        }
        (Some((key, rest)), Some(n)) if n.is_map() => values_at(last(n, key).map(|(_, v)| v), rest, &at.down(*key)),
        _ => one(None),
    }
}

/// The resource (name, entry) of the template the keyword stands in, from the path.
fn own_resource<'t>(ctx: &Ctx<'t>) -> Option<(String, &'t Node)> {
    match ctx.path.get(1) {
        Some(Seg::Key(entry)) => str_of(&entry.0).map(|n| (n, &entry.1)),
        _ => None,
    }
}

/// E3673: an instance without `ImageId` needs a launch template that has one. Conditions (`Fn::If`, a `Condition` on
/// either resource) need the solver: silent.
fn e3673<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some((_, own)) = own_resource(ctx) else { return Vec::new() };
    let Some(Seg::Key(resources)) = ctx.path.first() else { return Vec::new() };
    // an `Fn::If` elsewhere (`Tags`) does not touch the walk of `ImageId` and `LaunchTemplate` (pc-205 lo/005551)
    let near_if = inst.node.entries().iter().any(|(k, v)| matches!(py(k), Py::Str(s) if s == "Fn::If" || s == "ImageId" || s == "LaunchTemplate") && (k.as_str() == Some("Fn::If") || has_if(v)));
    if last(own, "Condition").is_some() {
        return Vec::new();
    }
    // an `Fn::If` branch or a resolved value that is no mapping: `get_value_from_path` gives None and no launch
    // template, so the error lands on the value (rut 10-E3673, tests/cases_76/E3673-branches)
    if !inst.is_map() {
        return vec![VError::new("'ImageId' is a required property".to_string())];
    }
    if near_if {
        return Vec::new();
    }
    // `ImageId: {Ref: AWS::NoValue}` resolves to None with the validator's path at the `Ref`: the error lands there
    // (`path` relative to the properties, pc-205 lo/001312)
    let novalue = last(inst.node, "ImageId").filter(|(_, v)| is_novalue(v));
    let required = || {
        let mut e = VError::new("'ImageId' is a required property".to_string());
        if let Some(entry) = novalue {
            e.path.push_back(Seg::Key(entry));
            if let Some(r) = entry.1.entries().first() {
                e.path.push_back(Seg::Key(r));
            }
        }
        vec![e]
    };
    let mut out = Vec::new();
    for image in value_at(Some(inst.node), &["ImageId"]) {
        if image.is_some_and(truthy) {
            continue;
        }
        if image.is_some_and(is_novalue) {
            return Vec::new();
        }
        let mut templates = Vec::new();
        for lt in value_at(Some(inst.node), &["LaunchTemplate"]) {
            if !lt.is_some_and(truthy) {
                continue;
            }
            for id in value_at(lt, &["LaunchTemplateId"]) {
                if id.is_none() {
                    templates.extend(value_at(lt, &["LaunchTemplateName"]));
                }
                templates.push(id);
            }
        }
        if templates.is_empty() {
            out.extend(required());
            continue;
        }
        for t in templates.into_iter().flatten() {
            let Some((k, v)) = crate::schema::is_function(&Inst::of(t)) else { continue };
            let name = match k {
                "Ref" => match str_of(v) {
                    Some(n) if TPL.with(|x| x.borrow().parameters.as_ref().is_some_and(|p| p.iter().any(|(m, _)| *m == n))) => continue,
                    Some(n) => n,
                    None => return Vec::new(),
                },
                "Fn::GetAtt" => match v.items().first().map_or_else(|| str_of(v), str_of) {
                    Some(n) => n.split('.').next().unwrap_or_default().to_string(),
                    None => return Vec::new(),
                },
                _ => continue,
            };
            let known = TPL.with(|x| x.borrow().resources.as_ref().map(|r| r.iter().rev().find(|(m, _, _)| *m == name).map(|(_, ty, c)| (ty.clone(), *c))));
            let Some(known) = known else { return Vec::new() };
            if k == "Ref" && known.is_none() {
                continue;
            }
            let lt = match known {
                Some((ty, false)) if ty == "AWS::EC2::LaunchTemplate" => last(&resources.1, &name).map(|(_, v)| v),
                Some((_, true)) => return Vec::new(),
                _ => None,
            };
            if lt.is_some_and(has_if) {
                return Vec::new();
            }
            for v in value_at(lt, &["Properties", "LaunchTemplateData", "ImageId"]) {
                if v.is_none() && image.is_none() {
                    out.extend(required());
                }
            }
        }
    }
    out
}

thread_local! {
    /// E3060 (rule, VPC, CIDR as `str(network)`, its bits) and E3064 (rule, VPC key, service key) seen so far.
    static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
}

/// (rule, VPC, CIDR or service, network bits, the conditions pinned there).
type Seen = (&'static str, String, String, (u32, u32), Vec<(String, bool)>);

/// `ipaddress.ip_network(s)` for IPv4 (strict: no host bits), as (address, prefix length).
/// E3732 (`PrefixListMaxEntries`, cfn-lint 1.63): more literal `Entries` than a literal `MaxEntries`.
fn e3732<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.node.is_map() {
        return Vec::new();
    }
    let Some(entries) = last(inst.node, "Entries").filter(|(_, e)| e.is_seq()) else { return Vec::new() };
    let max: i128 = match last(inst.node, "MaxEntries").map(|(_, m)| py(m)) {
        Some(Py::Int(i)) => i,
        // `str.isdigit()` then `int()`: ASCII digits here (other Unicode digits are not ported: silent)
        Some(Py::Str(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => match s.parse() {
            Ok(n) => n,
            Err(_) => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let n = entries.1.items().len() as i128;
    if n > max {
        return err(format!("'Entries' has {n} entries which exceeds 'MaxEntries' of {max}"), Some(entries));
    }
    Vec::new()
}

fn ipv4_network(s: &str) -> Option<(u32, u32)> {
    let (addr, prefix) = s.split_once('/').unwrap_or((s, "32"));
    let len: u32 = if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) { prefix.parse().ok().filter(|l| *l <= 32)? } else { return None };
    let ip = u32::from(addr.parse::<std::net::Ipv4Addr>().ok()?);
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    (ip & !mask == 0).then_some((ip, len))
}

/// E3060: the IPv4 CIDRs of the subnets of one VPC do not overlap (IPv6 is left silent), under conditions that can hold
/// together.
fn e3060<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let mut out = Vec::new();
    if inst.is_map() && last(inst.node, "Fn::If").is_none() {
        let _ = subnet_overlaps(inst.node, ctx, &mut out);
    }
    out
}

/// `VpcSubnetOverlap.validate`; `None` where it stops.
fn subnet_overlaps<'t>(subnet: &'t Node, ctx: &Ctx<'t>, out: &mut Vec<VError<'t>>) -> Option<()> {
    for (vpc, at) in values_at(Some(subnet), &["VpcId"], &Place::of(ctx)?)? {
        let vpc = match crate::schema::is_function(&Inst::of(vpc?)) {
            Some(("Fn::GetAtt", v)) => v.items().first().map_or_else(|| str_of(v), str_of)?.split('.').next()?.to_string(),
            Some(("Ref", v)) => str_of(v)?,
            Some(_) => return None,
            None => str_of(vpc?)?,
        };
        for (cidr, at) in values_at(Some(subnet), &["CidrBlock"], &at)? {
            let Some(net) = cidr.and_then(str_of).and_then(|c| ipv4_network(&c)) else { continue };
            let text = cidr_text(net);
            let seen = SEEN.with(|s| s.borrow().clone());
            for (_, _, saved, (ip, len), pins) in seen.iter().filter(|(rule, v, ..)| *rule == "E3060" && *v == vpc) {
                let shorter = net.1.min(*len);
                let mask = if shorter == 0 { 0 } else { u32::MAX << (32 - shorter) };
                if (net.0 & mask) != (ip & mask) || at.evolve(pins)?.is_none() {
                    continue;
                }
                // `path=deque(cidr_block_validator.context.path.path[1:])`: a path from the root, minus `Resources`,
                // under the properties' own path; json shows it, the position falls back to the resource
                let mut e = VError::new(format!("{} overlaps with {}", repr(&text), repr(saved)));
                e.json_tail = at.path[1..].to_vec();
                // (in a branch of a `Properties` that is an `Fn::If`, to that key)
                if let Some((Seg::Index(i), above)) = ctx.path.split_last() {
                    e.path_override = Some(above.into());
                    e.json_below_override = std::iter::once((*i).into()).chain(e.json_tail.drain(..)).collect();
                }
                out.push(e);
            }
            SEEN.with(|s| s.borrow_mut().push(("E3060", vpc.clone(), text, net, at.pins)));
        }
    }
    Some(())
}

/// E3027: a `rate(Value Unit)` or a six-field `cron(...)` (`RuleScheduleExpression`).
fn e3027<'t>(s: &str) -> Vec<VError<'t>> {
    let inner = || s.find('(').zip(s.find(')')).map_or("", |(a, b)| s.get(a + 1..b).unwrap_or(""));
    let one = |m: String| err(m, None);
    if s.starts_with("rate(") && s.ends_with(')') {
        let rate = inner();
        if rate.is_empty() {
            return one(format!("{} is not of type 'string'", repr(rate)));
        }
        let items: Vec<&str> = rate.split(' ').collect();
        if items.len() != 2 {
            return one(format!("{} has to be of format rate(Value Unit)", repr(rate)));
        }
        if !items[0].is_ascii() {
            return Vec::new();
        }
        if items[0].is_empty() || !items[0].bytes().all(|b| b.is_ascii_digit()) {
            return one(format!("{} is not of type 'integer'", repr(items[0])));
        }
        let value: f64 = items[0].parse().unwrap_or(f64::INFINITY);
        let mut out = Vec::new();
        if value <= 0.0 {
            out.extend(one(format!("{} is less than the minimum of 0", repr(items[0]))));
        }
        let periods: [&str; 3] = if value <= 1.0 { ["minute", "hour", "day"] } else { ["minutes", "hours", "days"] };
        if !periods.contains(&items[1]) {
            out.extend(one(format!("{} is not one of [{}]", repr(items[1]), periods.map(repr).join(", "))));
        }
        out
    } else if s.starts_with("cron(") && s.ends_with(')') {
        let cron = inner();
        if cron.is_empty() {
            return one(format!("{} is not of type 'string'", repr(cron)));
        }
        // cfn-lint 1.63: `str.split()` (any run of whitespace), one trailing comma dropped per field
        let items: Vec<&str> = cron.split(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)).filter(|x| !x.is_empty()).map(|x| x.strip_suffix(',').unwrap_or(x)).collect();
        let Some(first) = items.first() else { return Vec::new() }; // `items[0]` raises there: not ported
        if items.len() != 6 {
            return one(format!("{} is not of length 6. (Minutes Hours Day-of-month Month Day-of-week Year)", repr(first)));
        }
        if items[2] != "?" && items[4] != "?" {
            return one(format!("{} specifies both Day-of-month and Day-of-week. (Minutes Hours Day-of-month Month Day-of-week Year)", repr(cron)));
        }
        Vec::new()
    } else {
        one(format!("{} has to be either 'cron()' or 'rate()'", repr(s)))
    }
}

/// `len(json.dumps(s, ensure_ascii=False).encode())` of a string.
fn json_len(s: &str) -> usize {
    2 + s.chars().map(|c| match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }).sum::<usize>()
}

/// E3697: the string variables of a function, as compact JSON, fit in 4 KB.
fn e3697<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() {
        return Vec::new();
    }
    let mut vars: Vec<(String, Option<String>)> = Vec::new();
    for (k, v) in inst.node.entries() {
        let Some(k) = str_of(k) else { continue };
        let v = str_of(v);
        match vars.iter_mut().find(|(n, _)| *n == k) {
            // a later duplicate keeps the first place (dict order) and replaces the value
            Some(slot) => slot.1 = v,
            None => vars.push((k, v)),
        }
    }
    let kept: Vec<_> = vars.iter().filter_map(|(k, v)| v.as_ref().map(|v| (k, v))).collect();
    let total = 2 + kept.iter().map(|(k, v)| json_len(k) + 1 + json_len(v)).sum::<usize>() + kept.len().saturating_sub(1);
    if total > 4096 {
        return err(format!("Lambda environment variables total size ({total}) exceeds the 4 KB (4096 bytes) limit"), None);
    }
    Vec::new()
}

/// E3053: with `awsvpc` the host port of a mapping equals its container port (`str()` of both).
fn e3053<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() || has_if(inst.node) || last(inst.node, "NetworkMode").and_then(|(_, v)| str_of(v)).as_deref() != Some("awsvpc") {
        return Vec::new();
    }
    let port = |n: &Node| match py(n) {
        Py::Str(s) => Some((s.to_string(), repr(&s))),
        Py::Int(i) => Some((i.to_string(), i.to_string())),
        Py::Bool(b) => Some((if b { "True" } else { "False" }.to_string(), if b { "True" } else { "False" }.to_string())),
        _ => None,
    };
    let mut out = Vec::new();
    let Some(defs @ (_, list)) = last(inst.node, "ContainerDefinitions") else { return out };
    for (i, def) in list.items().iter().enumerate() {
        let Some(maps @ (_, mappings)) = def.is_map().then(|| last(def, "PortMappings")).flatten() else { continue };
        for (j, m) in mappings.items().iter().enumerate() {
            let (Some(host @ (_, h)), Some((_, c))) = (m.is_map().then(|| last(m, "HostPort")).flatten(), m.is_map().then(|| last(m, "ContainerPort")).flatten()) else { continue };
            let (Some((hs, hr)), Some((cs, cr))) = (port(h), port(c)) else { continue };
            if hs != cs {
                let mut e = VError::new(format!("{hr} does not equal {cr}"));
                e.path.extend([Seg::Key(defs), Seg::Index(i), Seg::Key(maps), Seg::Index(j), Seg::Key(host)]);
                out.push(e);
            }
        }
    }
    out
}

/// E3057: the default cache behavior targets an origin or origin group `Id`.
fn e3057<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() || has_if(inst.node) {
        return Vec::new();
    }
    let Some(behavior @ (_, b)) = last(inst.node, "DefaultCacheBehavior") else { return Vec::new() };
    let Some(target @ (_, t)) = b.is_map().then(|| last(b, "TargetOriginId")).flatten() else { return Vec::new() };
    let Some(want) = str_of(t) else { return Vec::new() };
    let mut ids = Vec::new();
    for id in value_at(Some(inst.node), &["Origins", "*", "Id"]) {
        match id.map(py) {
            Some(Py::Str(s)) if s == want => return Vec::new(),
            Some(Py::Str(s)) => ids.push(s.to_string()),
            _ => return Vec::new(),
        }
    }
    for id in value_at(Some(inst.node), &["OriginGroups", "Items", "*", "Id"]) {
        match id.map(py) {
            None | Some(Py::None) => continue,
            Some(Py::Str(s)) if s == want => return Vec::new(),
            Some(Py::Str(s)) => ids.push(s.to_string()),
            _ => return Vec::new(),
        }
    }
    let mut e = VError::new(format!("{} is not one of [{}]", repr(&want), ids.iter().map(|s| repr(s)).collect::<Vec<_>>().join(", ")));
    e.path.extend([Seg::Key(behavior), Seg::Key(target)]);
    vec![e]
}

/// `VpcEndpointPrivateDnsDuplicate._resolve_key`.
fn endpoint_key(n: &Node) -> Option<String> {
    if let Some(s) = str_of(n) {
        return Some(s);
    }
    match crate::schema::is_function(&Inst::of(n)) {
        Some(("Ref", v)) => str_of(v).map(|v| format!("Ref:{v}")),
        // cfn-lint 1.64: every part of the attribute, and the variables a `Fn::Sub` string uses
        Some(("Fn::GetAtt", v)) => {
            let parts: Vec<String> = if v.is_seq() { v.items().iter().map(|p| py(p).str()).collect() } else { vec![py(v).str()] };
            Some(format!("GetAtt:{}", parts.join(".")))
        }
        Some(("Fn::Sub", v)) if !v.is_seq() => str_of(v).map(|v| format!("Sub:{v}")),
        Some(("Fn::Sub", v)) => {
            let items = v.items();
            let first = items.first()?;
            let head = py(first).str();
            match items.get(1) {
                Some(vars) if vars.is_map() && str_of(first).is_some() => {
                    let referenced = sub_parameters(&head);
                    let used: Vec<&(Node, Node)> = vars.entries().iter().filter(|(k, _)| str_of(k).is_some_and(|k| referenced.contains(&k))).collect();
                    if used.is_empty() {
                        Some(format!("Sub:{head}"))
                    } else {
                        let map = Node { kind: crate::load::Kind::Map(used.into_iter().cloned().collect()), start: vars.start, end: vars.end };
                        Some(format!("Sub:{head}:{}", canon(&map)))
                    }
                }
                Some(vars) => Some(format!("Sub:{head}:{}", canon(vars))),
                None => Some(format!("Sub:{head}")),
            }
        }
        _ => None,
    }
}

/// `REGEX_SUB_PARAMETERS.findall` (`\${\s*([^!\s].*?)\s*}`): the names a `Fn::Sub` string refers to.
fn sub_parameters(s: &str) -> Vec<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < cs.len() {
        if !(cs[i] == '$' && cs[i + 1] == '{') {
            i += 1;
            continue;
        }
        let mut st = i + 2;
        while st < cs.len() && cs[st].is_whitespace() {
            st += 1;
        }
        let ends_at = |j: usize| -> Option<usize> {
            let mut k = j;
            while k < cs.len() && cs[k].is_whitespace() {
                k += 1;
            }
            (k < cs.len() && cs[k] == '}').then_some(k)
        };
        let mut found = None;
        if st < cs.len() && cs[st] != '!' {
            let mut j = st + 1;
            while j <= cs.len() {
                if let Some(k) = ends_at(j) {
                    found = Some((j, k));
                    break;
                }
                if j == cs.len() || cs[j] == '\n' {
                    break;
                }
                j += 1;
            }
        }
        match found {
            Some((j, k)) => {
                out.push(cs[st..j].iter().collect());
                i = k + 1;
            }
            None => i += 1,
        }
    }
    out
}

/// A value as `json.dumps(sort_keys=True, default=str)` tells values apart (a mapping keeps its last key, sorted).
fn canon(n: &Node) -> String {
    use crate::load::Kind;
    match &n.kind {
        Kind::Map(m) => {
            let mut kv: Vec<(String, String)> = Vec::new();
            for (k, v) in m {
                let k = py(k).str();
                kv.retain(|(x, _)| *x != k);
                kv.push((k, canon(v)));
            }
            kv.sort();
            format!("{{{}}}", kv.iter().map(|(k, v)| format!("{}: {v}", repr(k))).collect::<Vec<_>>().join(", "))
        }
        Kind::Seq(s) => format!("[{}]", s.iter().map(canon).collect::<Vec<_>>().join(", ")),
        Kind::Scalar { .. } => match py(n) {
            Py::Date(..) | Py::DateTime(_) => repr(&py(n).str()),
            p => p.repr(),
        },
    }
}

/// E3064: one interface endpoint with private DNS per service and VPC.
fn e3064<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    // the resource's `Condition` is pinned in the context (a name the context does not hold pins nothing)
    let Some((_, own)) = own_resource(ctx).filter(|_| inst.is_map() && !has_if(inst.node)) else { return Vec::new() };
    // `Properties` pins a string `Condition` the context holds; anything else (a mapping, an unknown name, a
    // condition that can never hold) pins nothing (Linux lot 3022 lo/002838: `Condition: {Fn::Base64: …}`)
    let pin = match last(own, "Condition").and_then(|(_, c)| matches!(py(c), Py::Str(_)).then(|| str_of(c)).flatten()) {
        Some(c) if crate::rules_resources::conditions().is_some_and(|all| all.contains(&c)) && crate::conditions::context_sat(&[(c.clone(), true)]) != Some(false) => c,
        _ => String::new(),
    };
    let get = |k: &str| last(inst.node, k).map(|(_, v)| v);
    if get("VpcEndpointType").and_then(str_of).as_deref() != Some("Interface") || !get("PrivateDnsEnabled").is_some_and(|v| matches!(py(v), Py::Bool(true))) {
        return Vec::new();
    }
    let (Some(vpc), Some(service)) = (get("VpcId").and_then(endpoint_key), get("ServiceName").and_then(endpoint_key)) else { return Vec::new() };
    SEEN.with(|seen| {
        let mut seen = seen.borrow_mut();
        // the service key carries the endpoint's pinned condition after a NUL: an earlier endpoint counts when both
        // pins can hold together (`conditions.evolve(saved)` does not raise `Unsatisfiable`)
        let earlier: Vec<String> = seen.iter().filter(|(r, v, ..)| *r == "E3064" && *v == vpc).filter_map(|(_, _, s, ..)| s.split_once('\0').filter(|(x, _)| *x == service).map(|(_, c)| c.to_string())).collect();
        seen.push(("E3064", vpc, format!("{service}\0{pin}"), (0, 0), Vec::new()));
        // `conditions.evolve(saved)` over the context that pins the endpoint's own condition: the context's
        // `_is_satisfiable` (a broken condition is the shared symbol of `Equals [None, None]`, Linux lot 3022 lo/000126)
        let together = |c: &str| -> Option<bool> {
            let mut pins: Vec<(String, bool)> = [pin.as_str(), c].into_iter().filter(|x| !x.is_empty()).map(|x| (x.to_string(), true)).collect();
            pins.dedup();
            if pins.is_empty() {
                return Some(true);
            }
            crate::conditions::context_sat(&pins)
        };
        let Some(n) = earlier.iter().map(|c| together(c)).try_fold(0, |n, t| t.map(|t| n + usize::from(t))) else { return Vec::new() };
        (0..n).flat_map(|_| err("Only one Interface VPC Endpoint per service can have 'PrivateDnsEnabled' set to true in a VPC. A second endpoint will fail to create due to a conflicting private DNS domain.".into(), None)).collect()
    })
}

type Pins = Vec<(String, bool)>;
/// (resource, name, path, pins) of an output artifact name.
type Output = (String, String, String, Option<Pins>);

thread_local! {
    /// E3701: output artifact names seen so far in the template walk (resource, name, path, condition pins; `None`
    /// where an `Fn::If` was resolved without its key in the path, so its branch is not known).
    static OUTPUTS: RefCell<Vec<Output>> = const { RefCell::new(Vec::new()) };
}

/// `context.conditions.status` along the path: each `Fn::If` key then branch index pins its condition (1 true, 2
/// false). `None` where a value on the way is an `Fn::If` whose key is not in the path (resolved by `properties`).
fn path_pins(ctx: &Ctx) -> Option<Pins> {
    let mut pins = Pins::new();
    for (i, seg) in ctx.path.iter().enumerate() {
        let Seg::Key((k, item)) = seg else { continue };
        if py(k).repr() == "'Fn::If'" {
            let (Some(name), Some(Seg::Index(b))) = (item.items().first().and_then(|c| c.as_str()), ctx.path.get(i + 1)) else { return None };
            pins.push((name.to_string(), *b == 1));
        } else if item.is_map() && item.entries().len() == 1 && item.get("Fn::If").is_some()
            && !matches!(ctx.path.get(i + 1), Some(Seg::Key((k, _))) if py(k).repr() == "'Fn::If'")
        {
            return None;
        }
    }
    Some(pins)
}

/// `conditions.evolve(other)` from `pins`: a condition pinned both ways raises `Unsatisfiable`, else the solver
/// decides (`None` where unsure).
fn pins_together(pins: &Pins, other: &Pins) -> Option<bool> {
    if pins.iter().any(|(c, v)| other.iter().any(|(d, w)| c == d && v != w)) {
        return Some(false);
    }
    let all: Pins = pins.iter().chain(other).cloned().collect();
    if all.is_empty() { Some(true) } else { crate::rules_resources::satisfiable(&all) }
}

/// E3701: an input artifact names an output artifact defined before it in the walk; an output name is not defined
/// twice. Under `Fn::If` an earlier name counts only where its conditions can hold with the current ones.
fn e3701<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(name) = inst.as_str() else { return Vec::new() };
    let Some((resource, _)) = own_resource(ctx) else { return Vec::new() };
    let path: String = ctx.path.iter().map(|s| match s {
        Seg::Key((k, _)) => format!("{}/", py(k).repr()),
        Seg::Index(i) => format!("{i}/"),
    }).collect();
    let keys: Vec<String> = path_keys(ctx).collect();
    let pins = path_pins(ctx);
    OUTPUTS.with(|o| {
        let mut o = o.borrow_mut();
        let same = |r: &String, n: &String| *r == resource && n == name;
        if keys.iter().any(|k| k == "OutputArtifacts") {
            for (r, n, p, q) in o.iter() {
                if !same(r, n) {
                    continue;
                }
                if *p == path && *q == pins {
                    return Vec::new();
                }
                match pins.as_ref().zip(q.as_ref()).and_then(|(a, b)| pins_together(a, b)) {
                    Some(true) => return err(format!("{} is already a defined 'OutputArtifact' Name", repr(name)), None),
                    Some(false) => {}
                    None => return Vec::new(),
                }
            }
            o.push((resource, name.to_string(), path, pins));
            Vec::new()
        } else if keys.iter().any(|k| k == "InputArtifacts") {
            let together: Vec<Option<bool>> = o.iter().filter(|(r, n, _, _)| same(r, n))
                .map(|(_, _, _, q)| pins.as_ref().zip(q.as_ref()).and_then(|(a, b)| pins_together(a, b))).collect();
            if together.iter().all(|t| *t == Some(false)) {
                err(format!("{} is not previously defined as an 'OutputArtifact'", repr(name)), None)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    })
}

/// E3504: at least 90 days between cold storage and deletion (integers only). `instance.get` on anything but a
/// mapping raises and the `cfnLint` keyword reports it: E1101, or W1030 for a resolved `Ref` (rut 02-E1101).
fn e3504<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() {
        let mut e = VError::new(crate::rules_bulk::no_get(inst, ctx));
        e.keyword = Some("cfnLint".into());
        return vec![e];
    }
    let int = |k: &str| match last(inst.node, k).map(|(_, v)| py(v)) {
        Some(Py::Int(i)) => Some(i),
        _ => None,
    };
    match (int("DeleteAfterDays"), int("MoveToColdStorageAfterDays"), last(inst.node, "DeleteAfterDays")) {
        (Some(d), Some(m), at) if d - m < 90 => err(format!("DeleteAfterDays {d} must be at least 90 days after MoveToColdStorageAfterDays {m}"), at),
        _ => Vec::new(),
    }
}

/// E3041: the record `Name` lies in `HostedZoneName`. A value under `Fn::If` needs the condition scenarios: silent.
fn e3041<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() || last(inst.node, "Fn::If").is_some() {
        return Vec::new();
    }
    let (Some(name_at), Some(zone_at)) = (last(inst.node, "Name"), last(inst.node, "HostedZoneName")) else { return Vec::new() };
    let (Py::Str(name), Py::Str(zone)) = (py(&name_at.1), py(&zone_at.1)) else { return Vec::new() };
    let mut out = Vec::new();
    let zone_dot = if zone.ends_with('.') { zone.to_string() } else {
        out.extend(err(format!("{} must end in a dot", repr(&zone)), Some(zone_at)));
        format!("{zone}.")
    };
    let name_dot = if name.ends_with('.') { name.to_string() } else { format!("{name}.") };
    if name_dot != zone_dot && !name_dot.ends_with(&format!(".{zone_dot}")) {
        out.extend(err(format!("{} must be a subdomain of or equal to {}", repr(&name), repr(&zone)), Some(name_at)));
    }
    out
}

/// E3061: the `Days` of an archive tier (an integer, or a string `int()` takes) within the tier's bounds.
fn e3061<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if !inst.is_map() {
        return Vec::new();
    }
    let Some(Py::Str(tier)) = last(inst.node, "AccessTier").map(|(_, v)| py(v)) else { return Vec::new() };
    let Some(days_at) = last(inst.node, "Days") else { return Vec::new() };
    let days = match py(&days_at.1) {
        Py::Int(i) => i,
        Py::Str(s) => match s.trim().parse::<i128>() {
            Ok(i) => i,
            Err(_) => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let (low, high) = match tier.as_ref() {
        "ARCHIVE_ACCESS" => (90, 730),
        "DEEP_ARCHIVE_ACCESS" => (180, 730),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    if days < low {
        out.extend(err(format!("{days} is less than the minimum of {low}"), Some(days_at)));
    }
    if days > high {
        out.extend(err(format!("{days} is greater than the maximum of {high}"), Some(days_at)));
    }
    out
}

/// E3700: a `Source` action in the first stage only. A stage under `Fn::If` may vanish: silent.
fn e3700<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(category) = inst.as_str() else { return Vec::new() };
    let key = |s: &Seg| match s {
        Seg::Key((k, _)) => str_of(k),
        Seg::Index(_) => None,
    };
    let path = ctx.path.get(3..).unwrap_or_default();
    let Some(mut i) = path.iter().position(|s| key(s).as_deref() == Some("Stages")) else { return Vec::new() };
    let first = loop {
        let Some(seg) = path.get(i) else { return Vec::new() };
        match seg {
            Seg::Key(_) if key(seg).as_deref() == Some("Fn::If") => i += 2,
            Seg::Index(_) if path.get(i + 1).and_then(key).as_deref() == Some("Fn::If") => return Vec::new(),
            Seg::Index(n) => break *n == 0,
            Seg::Key(_) => i += 1,
        }
    };
    const LATER: [&str; 6] = ["Build", "Approval", "Deploy", "Test", "Invoke", "Compute"];
    match first {
        true if category != "Source" => err(format!("{} is not one of ['Source']", repr(category)), None),
        false if !LATER.contains(&category) => err(format!("{} is not one of [{}]", repr(category), LATER.map(repr).join(", ")), None),
        _ => Vec::new(),
    }
}

fn batch<'t>(id: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let tpl = |f: &dyn Fn(&Tpl) -> Vec<VError<'t>>| TPL.with(|t| f(&t.borrow()));
    match id {
        "W3698" => w3698(inst),
        "W3704" => both(inst, "CachePolicyId", "ForwardedValues", "'ForwardedValues' is ignored when 'CachePolicyId' is specified"),
        "W3671" => ignored_by(inst, "VolumeType", "Iops", |v| ["gp2", "st1", "sc1", "standard"].contains(&v)),
        "W3699" => ignored_by(inst, "Engine", "ReplicaMode", |v| !["oracle", "custom-oracle", "db2"].iter().any(|e| v.starts_with(e))),
        "W3705" => {
            const SETTINGS: [&str; 8] = ["CacheDataEncrypted", "CacheTtlInSeconds", "CachingEnabled", "DataTraceEnabled", "LoggingLevel", "MetricsEnabled", "ThrottlingBurstLimit", "ThrottlingRateLimit"];
            if !inst.is_map() || inst.node.entries().is_empty() || SETTINGS.iter().any(|k| last(inst.node, k).is_some()) {
                return Vec::new();
            }
            err("MethodSettings entry has no effect without a setting property (LoggingLevel, MetricsEnabled, CachingEnabled, etc.)".into(), None)
        }
        "W3700" => string(inst, |s| !["standard", "vpc"].contains(&s.to_lowercase().as_str()), |s| format!("{} is not a standard Domain value. Non-standard values are silently converted to 'vpc'.", repr(s))),
        "E3056" => string(inst, |s| s.contains(',') && s.split(',').any(|p| p.trim() == "EC2"), |s| format!("EC2 cannot be combined with other health check types. Got {}", repr(s))),
        "E2002" => string(inst, |s| !PARAMETER_TYPES.contains(&s) && !loose_type(s), |s| format!("{} is not one of [{}]", repr(s), PARAMETER_TYPES.map(repr).join(", "))),
        "W2002" => string(inst, |s| loose_type(s) && !PARAMETER_TYPES.contains(&s), |s| format!("{} is not an officially documented CloudFormation parameter type. While CloudFormation may accept this type, it will not validate the parameter value.", repr(s))),
        "E2531" => match inst.as_str().and_then(|n| runtime(n).map(|r| (n, r))) {
            Some((n, row)) if !row[1].is_empty() && row[1] <= today().as_str() && (row[2].is_empty() || row[2] > today().as_str()) => err(deprecated_message(n, row), None),
            _ => Vec::new(),
        },
        "E3038" => tpl(&|t| if t.sam { Vec::new() } else { string(inst, |s| s.starts_with("AWS::Serverless::"), |s| format!("{} type used without the serverless transform 'AWS::Serverless-2016-10-31'", repr(s))) }),
        "E3066" => tpl(&|t| match ctx.path.last() {
            Some(Seg::Key((k, _))) if !t.sam => err(format!("{} is a SAM resource attribute that requires the serverless transform 'AWS::Serverless-2016-10-31'", py(k).repr()), None),
            _ => Vec::new(),
        }),
        "E3716" => tpl(&|t| match (&t.regions, inst.as_str()) {
            (Some(regions), Some(s)) if regions.iter().all(|r| r == "us-east-1") && s.chars().count() > 204 => err(format!("{} is longer than 204 in 'us-east-1'", repr(s)), None),
            _ => Vec::new(),
        }),
        "W1011" => tpl(&|t| {
            if path_keys(ctx).any(|k| k != "Fn::If" && FUNCTIONS.contains(&k.as_str())) {
                return Vec::new();
            }
            match (&t.parameters, inst.as_str()) {
                // the `Ref` (E1020) stops with "is not of type 'string'" before W1011 for a parameter whose type is not
                // a valid scalar parameter type
                (Some(p), Some(s)) if p.iter().any(|(n, ty)| n == s && PARAMETER_TYPES.contains(&ty.as_str()) && !ty.contains("List<") && !ty.ends_with("CommaDelimitedList") && !ty.ends_with("CommaDelimitedList>")) => {
                    err("Use dynamic references over parameters for secrets".into(), None)
                }
                _ => Vec::new(),
            }
        }),
        "W3010" => tpl(&|t| {
            if t.cdk || path_keys(ctx).any(|k| FUNCTIONS.contains(&k.as_str())) {
                return Vec::new();
            }
            let zones: Vec<&Node> = if inst.node.is_seq() { inst.node.items().iter().collect() } else if inst.as_str().is_some() { vec![inst.node] } else { return Vec::new() };
            zones.into_iter().filter_map(str_of).filter(|z| z != "all").flat_map(|z| err(format!("Avoid hardcoding availability zones {}", repr(&z)), None)).collect()
        }),
        "E3005" => e3005(inst, ctx),
        "E3503" => e3503(inst),
        "E3673" => e3673(inst, ctx),
        "E3060" => e3060(inst, ctx),
        "E3732" => e3732(inst),
        "E3053" => e3053(inst),
        "E3697" => e3697(inst),
        "E3027" => inst.as_str().map(e3027).unwrap_or_default(),
        "E3057" => e3057(inst),
        "E3064" => e3064(inst, ctx),
        "E3701" => e3701(inst, ctx),
        "E3504" => e3504(inst, ctx),
        "E3041" => e3041(inst),
        "E3061" => e3061(inst),
        "E3700" => e3700(inst, ctx),
        "W3037" => tpl(&|t| crate::rules_policy::w3037(inst, ctx, t.sam)),
        "W2511" => crate::rules_policy::w2511(inst),
        "E3514" => crate::rules_policy::e3514(inst, ctx),
        "W3701" => match py(inst.node) {
            Py::Str(s) if !ssm_name(&s) => err(format!("{} does not match the recommended pattern. Parameter names beginning with 'aws' or 'ssm' are reserved and may not be available for all users.", repr(&s)), None),
            _ => Vec::new(),
        },
        "I3510" => tpl(&|t| crate::rules_policy::i3510(inst, t.parameters.as_deref())),
        _ => Vec::new(),
    }
}

/// W3701's `^(?i)((?!aws|ssm)[\w.-]+|\/(?!aws|ssm)[\w.-]+(\/[\w.-]+)*)$` (`regex`: the flag holds for the whole
/// pattern, `$` also before a final newline).
fn ssm_name(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let word = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '-');
    let free = |p: &str| {
        let head: String = p.chars().take(3).flat_map(char::to_lowercase).collect();
        !head.starts_with("aws") && !head.starts_with("ssm")
    };
    match s.strip_prefix('/') {
        Some(rest) => free(rest) && rest.split('/').all(word),
        None => free(s) && word(s),
    }
}

const BLOCK_DEVICES: [&str; 5] = [
    "Resources/AWS::EC2::Instance/Properties/BlockDeviceMappings/*",
    "Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData/BlockDeviceMappings/*",
    "Resources/AWS::EC2::SpotFleet/Properties/SpotFleetRequestConfigData/LaunchSpecifications/*/BlockDeviceMappings/*",
    "Resources/AWS::AutoScaling::LaunchConfiguration/Properties/BlockDeviceMappings/*",
    "Resources/AWS::OpsWorks::Instance/Properties/BlockDeviceMappings/*",
];

/// The keywords of the second batch: (rule, its `cfn_path`s). `/Ebs` after a block device path is W3671's.
fn batch_ids(keyword: &str) -> Vec<&'static str> {
    const TABLE: &[(&str, &[&str])] = &[
        ("E2002", &["Parameters/*/Type"]),
        ("W2002", &["Parameters/*/Type"]),
        ("E2531", &["Resources/AWS::Lambda::Function/Properties/Runtime", "Resources/AWS::Serverless::Function/Properties/Runtime", "Globals/Function/Runtime"]),
        ("E3005", &["Resources/*/DependsOn", "Resources/*/DependsOn/*"]),
        ("E3027", &["Resources/AWS::Events::Rule/Properties/ScheduleExpression"]),
        ("E3697", &["Resources/AWS::Lambda::Function/Properties/Environment/Variables"]),
        ("E3053", &["Resources/AWS::ECS::TaskDefinition/Properties"]),
        ("E3057", &["Resources/AWS::CloudFront::Distribution/Properties/DistributionConfig"]),
        ("E3060", &["Resources/AWS::EC2::Subnet/Properties"]),
        ("E3732", &["Resources/AWS::EC2::PrefixList/Properties"]),
        ("E3064", &["Resources/AWS::EC2::VPCEndpoint/Properties"]),
        ("E3673", &["Resources/AWS::EC2::Instance/Properties"]),
        ("E3701", &["Resources/AWS::CodePipeline::Pipeline/Properties/Stages/*/Actions/*/InputArtifacts/*/Name", "Resources/AWS::CodePipeline::Pipeline/Properties/Stages/*/Actions/*/OutputArtifacts/*/Name"]),
        ("E3503", &["Resources/AWS::CertificateManager::Certificate/Properties/DomainValidationOptions/*"]),
        ("E3038", &["Resources/*/Type"]),
        ("E3066", &["Resources/*/Connectors", "Resources/*/IgnoreGlobals"]),
        ("E3056", &["Resources/AWS::AutoScaling::AutoScalingGroup/Properties/HealthCheckType"]),
        ("E3504", &["Resources/AWS::Backup::BackupPlan/Properties/BackupPlan/BackupPlanRule/*/Lifecycle", "Resources/AWS::Backup::BackupPlan/Properties/BackupPlan/BackupPlanRule/*/CopyActions/*/Lifecycle"]),
        ("E3716", &["Resources/AWS::Lambda::Function/Properties/Layers/*"]),
        ("W1011", &[
            "Resources/AWS::DirectoryService::MicrosoftAD/Properties/Password", "Resources/AWS::DirectoryService::SimpleAD/Properties/Password", "Resources/AWS::ElastiCache::ReplicationGroup/Properties/AuthToken", "Resources/AWS::IAM::User/Properties/LoginProfile/Password",
            "Resources/AWS::KinesisFirehose::DeliveryStream/Properties/RedshiftDestinationConfiguration/Password", "Resources/AWS::OpsWorks::App/Properties/AppSource/Password", "Resources/AWS::OpsWorks::Stack/Properties/RdsDbInstances/*/DbPassword", "Resources/AWS::OpsWorks::Stack/Properties/CustomCookbooksSource/Password",
            "Resources/AWS::RDS::DBCluster/Properties/MasterUserPassword", "Resources/AWS::RDS::DBInstance/Properties/MasterUserPassword", "Resources/AWS::Redshift::Cluster/Properties/MasterUserPassword",
        ]),
        ("W3010", &[
            "Resources/AWS::AutoScaling::AutoScalingGroup/Properties/AvailabilityZones/*", "Resources/AWS::DAX::Cluster/Properties/AvailabilityZones/*", "Resources/AWS::DMS::ReplicationInstance/Properties/AvailabilityZone", "Resources/AWS::EC2::Host/Properties/AvailabilityZone",
            "Resources/AWS::EC2::Instance/Properties/AvailabilityZone", "Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData/Placement/AvailabilityZone", "Resources/AWS::EC2::SpotFleet/Properties/SpotFleetRequestConfigData/LaunchSpecifications/*/Placement/AvailabilityZone",
            "Resources/AWS::EC2::SpotFleet/Properties/SpotFleetRequestConfigData/LaunchTemplateConfigs/*/Overrides/*/AvailabilityZone", "Resources/AWS::EC2::Subnet/Properties/AvailabilityZone", "Resources/AWS::EC2::Volume/Properties/AvailabilityZone",
            "Resources/AWS::ElasticLoadBalancing::LoadBalancer/Properties/AvailabilityZones/*", "Resources/AWS::ElasticLoadBalancingV2::TargetGroup/Properties/Targets/*/AvailabilityZone", "Resources/AWS::EMR::Cluster/Properties/Instances/Placement/AvailabilityZone",
            "Resources/AWS::Glue::Connection/Properties/ConnectionInput/PhysicalConnectionRequirements/AvailabilityZone", "Resources/AWS::OpsWorks::Instance/Properties/AvailabilityZone", "Resources/AWS::RDS::DBCluster/Properties/AvailabilityZones/*", "Resources/AWS::RDS::DBInstance/Properties/AvailabilityZone",
        ]),
        ("W3698", &[BLOCK_DEVICES[0], BLOCK_DEVICES[1]]),
        ("W3699", &["Resources/AWS::RDS::DBInstance/Properties"]),
        ("W3700", &["Resources/AWS::EC2::EIP/Properties/Domain"]),
        ("W3704", &["Resources/AWS::CloudFront::Distribution/Properties/DistributionConfig/DefaultCacheBehavior", "Resources/AWS::CloudFront::Distribution/Properties/DistributionConfig/CacheBehaviors/*"]),
        ("W3705", &["Resources/AWS::ApiGateway::Stage/Properties/MethodSettings/*"]),
        ("E3041", &["Resources/AWS::Route53::RecordSet/Properties"]),
        ("E3061", &["Resources/AWS::S3::Bucket/Properties/IntelligentTieringConfigurations/*/Tierings/*"]),
        ("E3700", &["Resources/AWS::CodePipeline::Pipeline/Properties/Stages/*/Actions/*/ActionTypeId/Category"]),
        ("W3037", &["AWS::IAM::Policy/Properties/PolicyDocument/Statement/Action"]),
        ("W2511", &["AWS::IAM::Policy/Properties/PolicyDocument/Version"]),
        ("E3514", &["AWS::IAM::Policy/Properties/PolicyDocument/Statement/Resource"]),
        ("I3510", &["AWS::IAM::Policy/Properties/PolicyDocument/Statement"]),
        ("W3701", &["Resources/AWS::SSM::Parameter/Properties/Name"]),
    ];
    let mut ids: Vec<&'static str> = TABLE.iter().filter(|(id, kws)| kws.contains(&keyword) && reported(id)).map(|(id, _)| *id).collect();
    if keyword.strip_suffix("/Ebs").is_some_and(|k| BLOCK_DEVICES.contains(&k)) && reported("W3671") {
        ids.push("W3671");
    }
    ids
}

const PSEUDO: [&str; 8] = ["AWS::NoValue", "AWS::AccountId", "AWS::Partition", "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix", "AWS::NotificationARNs"];

fn dynamic_reference(s: &str) -> bool {
    static R: OnceLock<(crate::pyre::Regex, crate::pyre::Regex)> = OnceLock::new();
    let (a, b) = R.get_or_init(|| {
        let a = crate::pyre::Regex::new("^.*{{(resolve:.+)}}.*$").expect("pattern");
        let b = crate::pyre::Regex::new(r"\{\{\s+resolve\s*:\s*(?:ssm|ssm-secure|secretsmanager)\s*:").expect("pattern");
        (a, b)
    });
    a.search(s) || b.search(s)
}

/// E2001 swaps in a `patternProperties` that turns `add_cfn_lint_keyword` back on: the keywords under
/// `Parameters/*/<property>` of every parameter whose name matches `^[a-zA-Z0-9]+$` and that is a mapping.
fn parameter_keywords<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let mut out = Vec::new();
    if !inst.is_map() {
        return out;
    }
    let entries = inst.node.entries();
    for (i, entry) in entries.iter().enumerate() {
        let Some(name) = str_of(&entry.0) else { continue };
        let later = entries[i + 1..].iter().any(|(k, _)| str_of(k).as_deref() == Some(name.as_str()));
        if later || name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) || !entry.1.is_map() {
            continue;
        }
        for key in ["Type", "AllowedPattern"] {
            let Some(at) = last(&entry.1, key) else { continue };
            // `FunctionFilter.filter` sends a dynamic reference or a raw pseudo parameter to its own keyword instead
            if str_of(&at.1).is_some_and(|s| (ctx.validate_dynamic_references && dynamic_reference(&s)) || PSEUDO.contains(&s.as_str())) {
                continue;
            }
            let mut c = ctx.clone();
            c.path.extend([Seg::Key(entry), Seg::Key(at)]);
            c.cfn_path.extend([std::rc::Rc::from("*"), std::rc::Rc::from(key)]);
            c.strict_types = false;
            out.extend(cfn_lint(&format!("Parameters/*/{key}"), Inst::of(&at.1), &c).into_iter().map(|mut e| {
                e.path.push_front(Seg::Key(at));
                e.path.push_front(Seg::Key(entry));
                e
            }));
        }
    }
    out
}

/// `Ref.ref` then runs its child rules registered on the `cfn_path` the `Ref` stands on with the referenced name
/// (W1011: a `Ref` to a parameter where a secret goes).
pub fn ref_child<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(("Ref", value)) = crate::schema::is_function(&inst) else { return Vec::new() };
    if OFF.with(|o| *o.borrow()) != 0 || str_of(value).is_none() {
        return Vec::new();
    }
    let keyword = ctx.cfn_path.join("/");
    let mut out: Vec<VError<'t>> = batch_ids(&keyword).into_iter().filter(|id| *id == "W1011").flat_map(|id| {
        batch(id, Inst::of(value), ctx).into_iter().map(move |mut e| {
            e.rule.get_or_insert(id);
            e
        })
    }).collect();
    if IMAGE_IDS.contains(&keyword.as_str()) && reported("W2506") {
        out.extend(w2506(value, ctx));
    }
    out
}

/// `validator.cfn.graph.graph.in_edges(name)`: the sources of the edges into `name`, each once, in networkx's order
/// (by the first edge from that source).
fn sources(g: &crate::graph::Graph, name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in g.edges.iter().filter(|e| e.to == name) {
        if !out.contains(&e.from) {
            out.push(e.from.clone());
        }
    }
    out
}

/// The key at `validator.context.path.path[i]`, as a string.
fn path_key(ctx: &Ctx, i: usize) -> Option<String> {
    match ctx.path.get(i)? {
        Seg::Key((k, _)) => str_of(k),
        Seg::Index(_) => None,
    }
}

fn resource_type(t: &Tpl, name: &str) -> Option<String> {
    t.resources.as_ref()?.iter().find(|(n, _, _)| n == name).map(|(_, ty, _)| ty.clone())
}

/// W3660 `RestApiMixingDefinitions`: a `Body` of a RestApi that other API Gateway resources point at.
fn w3660<'t>(ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    const MIX: [&str; 6] = ["AWS::ApiGateway::Method", "AWS::ApiGateway::Model", "AWS::ApiGateway::Resource", "AWS::ApiGateway::GatewayResponse", "AWS::ApiGateway::RequestValidator", "AWS::ApiGateway::Authorizer"];
    let (Some(name), Some(key)) = (path_key(ctx, 1), path_key(ctx, 3)) else { return Vec::new() };
    TPL.with(|t| {
        let t = t.borrow();
        let Some(g) = &t.graph else { return Vec::new() };
        sources(g, &name).into_iter().filter_map(|src| {
            let ty = resource_type(&t, &src).filter(|ty| MIX.contains(&ty.as_str()))?;
            Some(VError::new(format!("Defining {} with a relation to resource {} of type {} may result in drift and orphaned resources", repr(&key), repr(&src), repr(&ty))))
        }).collect()
    })
}

/// W2530 `SnapStart`: `PublishedVersions` with no `AWS::Lambda::Version` pointing at the function (no
/// `AutoPublishAlias` for a SAM function).
fn w2530<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if !matches!(py(inst.node), Py::Str(s) if s == "PublishedVersions") {
        return Vec::new();
    }
    let Some(name) = path_key(ctx, 1) else { return Vec::new() };
    TPL.with(|t| {
        let t = t.borrow();
        if ctx.cfn_path.get(1).map(|s| &**s) == Some("AWS::Serverless::Function") {
            return if t.snap_sam.contains(&name) { vec![VError::new("'SnapStart' is enabled but 'AutoPublishAlias' is not configured")] } else { Vec::new() };
        }
        let attached = t.graph.as_ref().is_some_and(|g| sources(g, &name).iter().any(|s| resource_type(&t, s).as_deref() == Some("AWS::Lambda::Version")));
        if attached { Vec::new() } else { vec![VError::new("'SnapStart' is enabled but an 'AWS::Lambda::Version' resource is not attached")] }
    })
}

/// A value `get_value_from_path` would branch on or drop: an `Fn::If` or `AWS::NoValue` anywhere in it.
fn mentions(n: &Node) -> bool {
    matches!(py(n), Py::Str(s) if s == "AWS::NoValue") || n.entries().iter().any(|(k, v)| str_of(k).as_deref() == Some("Fn::If") || mentions(v)) || n.items().iter().any(mentions)
}

/// A CIDR (`None`: not a plain one) and where it stands.
type PlacedCidr = (Option<(u32, u32)>, Place);

/// `VpcSubnetCidr._get_vpc_cidrs`: `None` = an IPAM pool or a CIDR `ip_network` refuses, a network otherwise, with its
/// place. `None` overall where the port gives up: conditions it does not follow, an IPv6 network.
fn vpc_cidrs(props: Option<&Node>, at: &Place) -> Option<Vec<PlacedCidr>> {
    let mut out = Vec::new();
    for key in ["Ipv4IpamPoolId", "Ipv6IpamPoolId", "Ipv6Pool", "AmazonProvidedIpv6CidrBlock", "CidrBlock", "Ipv6CidrBlock"] {
        for (v, at) in values_at(props, &[key], at)? {
            let Some(v) = v else { continue };
            let net = match py(v) {
                _ if !["CidrBlock", "Ipv6CidrBlock"].contains(&key) => None,
                Py::Str(c) if c.contains(':') => return None,
                Py::Str(c) => ipv4_network(&c),
                _ => None,
            };
            out.push((net, at));
        }
    }
    Some(out)
}

fn cidr_text((ip, len): (u32, u32)) -> String {
    format!("{}/{len}", std::net::Ipv4Addr::from(ip))
}

/// E3059 `VpcSubnetCidr`: an IPv4 subnet CIDR outside every IPv4 CIDR of its VPC (the VPC's own and those of the
/// `AWS::EC2::VPCCidrBlock` resources whose `VpcId` names it). The error moves to the subnet's CIDR.
fn e3059<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    subnets_outside(inst, ctx).unwrap_or_default()
}

fn subnets_outside<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Option<Vec<VError<'t>>> {
    let vpc = path_key(ctx, 1)?;
    let own = Place::of(ctx)?;
    let mut nets = vpc_cidrs(Some(inst.node), &own)?.into_iter().map(|(n, _)| n).collect::<Option<Vec<_>>>()?;
    TPL.with(|t| {
        let t = t.borrow();
        let g = t.graph.as_ref()?;
        let attached = |src: &str| g.edges.iter().any(|e| e.to == vpc && e.from == src && e.path.starts_with(&["Properties".into(), "VpcId".into()]));
        // every CIDR of the attached resources of a type
        let cidrs = |ty: &str| -> Option<Vec<PlacedCidr>> {
            let mut out = Vec::new();
            for src in sources(g, &vpc).iter().filter(|s| resource_type(&t, s).as_deref() == Some(ty) && attached(s)) {
                let props = t.vpc_parts.iter().rev().find(|(n, _)| n == src).and_then(|(_, p)| p.as_ref());
                let at = Place { path: vec!["Resources".into(), src.as_str().into(), "Properties".into()], pins: own.pins.clone() };
                for (props, at) in values_at(props, &[], &at)? {
                    out.extend(vpc_cidrs(props, &at)?);
                }
            }
            Some(out)
        };
        let more = cidrs("AWS::EC2::VPCCidrBlock")?;
        let dynamic = more.iter().any(|(n, _)| n.is_none());
        nets.extend(more.into_iter().filter_map(|(n, _)| n));
        if dynamic || nets.is_empty() {
            return None;
        }
        let list = nets.iter().map(|n| repr(&cidr_text(*n))).collect::<Vec<_>>().join(", ");
        let inside = |(ip, len): (u32, u32)| nets.iter().any(|(vip, vlen)| len >= *vlen && (ip & if *vlen == 0 { 0 } else { u32::MAX << (32 - vlen) }) == *vip);
        Some(cidrs("AWS::EC2::Subnet")?.into_iter().filter_map(|(n, at)| n.map(|n| (n, at))).filter(|(n, _)| !inside(*n)).map(|(n, at)| {
            VError { path_override: Some(at.segs()), ..VError::new(format!("{} is not a valid subnet of [{list}]", repr(&cidr_text(n)))) }
        }).collect())
    })
}

/// E3702 `PipelineArtifactCounts._artifact_counts` as one schema per `Owner/Category/Provider` (`properties` and the
/// `required` keys whose `minItems` is above 0), from cfn-lint 1.61.0.
const ARTIFACT_COUNTS: &str = include_str!("../data/keyword-rules-e3702.json");

/// A mapping that is not a function: what `get_value_from_path` walks into without branching (`Err`: an `Fn::If` or
/// `AWS::NoValue` inside, left silent).
fn plain_map(n: &Node) -> Result<bool, ()> {
    if mentions(n) {
        return Err(());
    }
    Ok(n.is_map() && crate::schema::is_function(&Inst::of(n)).is_none())
}

/// E3702: the number of input and output artifacts an action type takes, " when using {owner, category, provider}".
fn e3702<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static TABLE: OnceLock<Json> = OnceLock::new();
    if plain_map(inst.node) != Ok(true) {
        return Vec::new();
    }
    let Some((_, id)) = last(inst.node, "ActionTypeId") else { return Vec::new() };
    if plain_map(id) != Ok(true) {
        return Vec::new();
    }
    let get = |k: &str| last(id, k).and_then(|(_, v)| str_of(v));
    let (Some(owner), Some(category), Some(provider)) = (get("Owner"), get("Category"), get("Provider")) else { return Vec::new() };
    let Some(schema) = json(&TABLE, ARTIFACT_COUNTS).get(&format!("{owner}/{category}/{provider}")) else { return Vec::new() };
    let using = format!("{{'Owner': {}, 'Category': {}, 'Provider': {}}}", repr(&owner), repr(&category), repr(&provider));
    let errs = Validator::new(schema, &Registry).iter_errors(inst, schema, ctx);
    if errs.iter().any(|e| e.unknown) {
        return Vec::new();
    }
    // `err.rule = self`: a function's own error (E1021 under `Fn::Base64`, E1018...) is E3702's here (pc_70)
    errs.into_iter().map(|mut e| {
        e.message = format!("{} when using {using}", e.message);
        e.rule = Some("E3702");
        e
    }).collect()
}

/// E3703 `PipelineActionConfiguration`: a `TemplatePath` that starts with no input artifact's name (the `RoleArn`
/// format is not ported: silent). More than one name is left silent too: cfn-lint prints a Python `set`.
fn e3703<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if plain_map(inst.node) != Ok(true) {
        return Vec::new();
    }
    let Some(conf) = last(inst.node, "Configuration") else { return Vec::new() };
    if plain_map(&conf.1) != Ok(true) {
        return Vec::new();
    }
    let Some(tp) = last(&conf.1, "TemplatePath") else { return Vec::new() };
    let path = match py(&tp.1) {
        Py::Str(s) => s.into_owned(),
        Py::None => return Vec::new(),
        _ if tp.1.is_map() || tp.1.is_seq() => return Vec::new(),
        _ => return Vec::new(),
    };
    let mut names: Vec<String> = Vec::new();
    if let Some((_, arts)) = last(inst.node, "InputArtifacts") {
        if mentions(arts) {
            return Vec::new();
        }
        for item in arts.items() {
            if plain_map(item) != Ok(true) {
                continue;
            }
            let Some((_, n)) = last(item, "Name") else { continue };
            match py(n) {
                Py::Str(n) if path.starts_with(&format!("{n}::")) => return Vec::new(),
                Py::Str(n) => {
                    if !names.iter().any(|x| *x == n) {
                        names.push(n.into_owned());
                    }
                }
                _ if n.is_map() || n.is_seq() || matches!(py(n), Py::None) => {}
                _ => return Vec::new(),
            }
        }
    }
    if names.len() > 1 {
        return Vec::new();
    }
    let head = path.split("::").next().unwrap_or_default();
    let mut e = VError::new(format!("{} is not one of [{}]", repr(head), names.iter().map(|n| repr(n)).collect::<Vec<_>>().join(", ")));
    e.keyword = Some("enum".into());
    let mut full = ctx.path.clone();
    full.push(Seg::Key(conf));
    full.push(Seg::Key(tp));
    e.path_override = Some(full.into_boxed_slice());
    vec![e]
}

/// W4001 `InterfaceParameterExists` (keyword `cfnParameter` of the Metadata interface schema): a parameter name the
/// template does not declare, `enum` of `context.parameters` in template order. Only a string is checked (Python's
/// equality of other values with the names is left silent).
fn w4001<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if inst.node.is_map() || inst.node.is_seq() {
        return Vec::new();
    }
    let value = py(inst.node);
    let (name, shown) = match &value {
        Py::Str(s) => (s.to_string(), repr(s)),
        other => (String::new(), other.repr()),
    };
    let string = matches!(value, Py::Str(_));
    TPL.with(|t| {
        let t = t.borrow();
        let Some(params) = &t.parameters else { return Vec::new() };
        if string && params.iter().any(|(n, _)| *n == name) {
            return Vec::new();
        }
        let list = params.iter().map(|(n, _)| repr(n)).collect::<Vec<_>>().join(", ");
        let mut e = VError::new(format!("{shown} is not one of [{list}]"));
        e.keyword = Some("enum".into());
        vec![e]
    })
}

/// `ServiceDynamicPorts._filter_resource_name`: the resource a `Ref` / `Fn::GetAtt` names (`Err`: cfn-lint raises).
fn named(n: &Node) -> Result<Option<String>, ()> {
    let Some((f, v)) = crate::schema::is_function(&Inst::of(n)) else { return Ok(None) };
    match f {
        "Ref" => Ok(str_of(v)),
        "Fn::GetAtt" => {
            let first = if v.is_seq() { v.items().first().ok_or(())? } else { v };
            let s = str_of(first).ok_or(())?;
            Ok(Some(s.split('.').next().unwrap_or_default().to_string()))
        }
        _ => Ok(None),
    }
}

/// `str()` of a port that is a `str` or an `int` (a bool is an int in Python).
fn port_text(n: &Node) -> Option<String> {
    match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        Py::Int(i) => Some(i.to_string()),
        Py::Bool(b) => Some(if b { "True" } else { "False" }.into()),
        _ => None,
    }
}

/// E3049 `ServiceDynamicPorts`: a load balancer container whose port mapping has host port 0 needs a target group
/// whose `HealthCheckPort` is `traffic-port`.
fn e3049<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let mut out = Vec::new();
    let _ = dynamic_ports(inst.node, ctx, &mut out);
    out
}

/// `ServiceDynamicPorts.validate`; `None` where cfn-lint raises or the conditions are not followed.
fn dynamic_ports<'t>(service: &'t Node, ctx: &Ctx<'t>, out: &mut Vec<VError<'t>>) -> Option<()> {
    const TRAFFIC: [&str; 8] = ["HTTP", "HTTPS", "TCP", "TLS", "UDP", "TCP_UDP", "QUIC", "TCP_QUIC"];
    // `_get_service_properties`: (task definition, container, port, target group) and the conditions they hold under
    let mut balanced = Vec::new();
    for (task, at) in values_at(Some(service), &["TaskDefinition"], &Place::of(ctx)?)? {
        let Some(task) = task.map(named).transpose().ok()?.flatten() else { continue };
        for (lb, at) in values_at(Some(service), &["LoadBalancers", "*"], &at)? {
            for (name, at) in values_at(lb, &["ContainerName"], &at)? {
                let Some(name) = name.and_then(str_of) else { continue };
                for (port, at) in values_at(lb, &["ContainerPort"], &at)? {
                    let Some(port) = port.and_then(port_text) else { continue };
                    for (group, at) in values_at(lb, &["TargetGroupArn"], &at)? {
                        if let Some(group) = group.map(named).transpose().ok()?.flatten() {
                            balanced.push((task.clone(), name.clone(), port.clone(), group, at));
                        }
                    }
                }
            }
        }
    }
    TPL.with(|t| {
        let t = t.borrow();
        // `get_resource_by_name`
        let resource = |name: &str, ty: &str, at: &Place| -> Option<Option<(&Node, Place)>> {
            let Some((_, _, node)) = t.ecs_parts.iter().rev().find(|(n, k, _)| n == name && k == ty) else { return Some(None) };
            let status: Vec<(String, bool)> = last(node, "Condition").and_then(|(_, c)| str_of(c)).into_iter().map(|c| (c, true)).collect();
            Some(at.evolve(&status)?.map(|p| (node, Place { path: vec!["Resources".into(), name.into()], ..p })))
        };
        for (task, name, port, group, at) in &balanced {
            let Some((task, at)) = resource(task, "AWS::ECS::TaskDefinition", at)? else { continue };
            // the containers of that name mapping that port to host port 0
            let mut hits = Vec::new();
            for (c, at) in values_at(Some(task), &["Properties", "ContainerDefinitions", "*"], &at)? {
                for (_, at) in values_at(c, &["Name"], &at)?.iter().filter(|(n, _)| n.and_then(str_of).as_ref() == Some(name)) {
                    for (m, at) in values_at(c, &["PortMappings", "*"], at)? {
                        for (_, at) in values_at(m, &["ContainerPort"], &at)?.iter().filter(|(p, _)| p.and_then(port_text).as_ref() == Some(port)) {
                            hits.extend(values_at(m, &["HostPort"], at)?.into_iter().filter(|(h, _)| h.and_then(port_text).as_deref() == Some("0")));
                        }
                    }
                }
            }
            for (_, at) in hits {
                let Some((group, at)) = resource(group, "AWS::ElasticLoadBalancingV2::TargetGroup", &at)? else { continue };
                for (check, at) in values_at(Some(group), &["Properties", "HealthCheckPort"], &at)? {
                    let keyword = match check {
                        // left out, it is `traffic-port` for the protocols that have ports, or where the protocol is not known
                        None => match last(group, "Properties").and_then(|(_, p)| last(p, "Protocol")).map(|(_, x)| py(x)) {
                            Some(Py::Str(x)) if !TRAFFIC.contains(&x.as_ref()) => "required",
                            _ => continue,
                        },
                        Some(h) if port_text(h).is_none() || matches!(py(h), Py::Str(s) if s == "traffic-port") => continue,
                        Some(_) => "const",
                    };
                    let mut e = VError::new("When using an ECS task definition of host port 0 and associating that container to an ELB the target group has to have a 'HealthCheckPort' of 'traffic-port'");
                    e.keyword = Some(keyword.into());
                    e.path_override = Some(at.segs());
                    out.push(e);
                }
            }
        }
        Some(())
    })
}

/// W2506 `ImageId`'s keywords (a child of `Ref.ref`).
const IMAGE_IDS: [&str; 7] = [
    "Resources/AWS::AutoScaling::LaunchConfiguration/Properties/ImageId",
    "Resources/AWS::Batch::ComputeEnvironment/Properties/ComputeResources/ImageId",
    "Resources/AWS::Cloud9::EnvironmentEC2/Properties/ImageId",
    "Resources/AWS::EC2::Instance/Properties/ImageId",
    "Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData/ImageId",
    "Resources/AWS::EC2::SpotFleet/Properties/SpotFleetRequestConfigData/LaunchSpecifications/*/ImageId",
    "Resources/AWS::ImageBuilder::Image/Properties/ImageId",
];

/// A key of a `path_override` (found again by name: `schema::location` compares keys, not addresses).
fn key_seg(key: &str) -> Seg<'static> {
    let n = |s: &str| Node { kind: Kind::Scalar { value: s.to_string(), plain: false }, start: Default::default(), end: Default::default() };
    Seg::Key(Box::leak(Box::new((n(key), n("")))))
}

/// W2506: a `Ref` to a parameter as an `ImageId` (outside any function) whose type is not an image id; the error
/// moves to the parameter's `Type` key. `Ref.ref` returned earlier (E1020) for a type that is a list or not valid.
fn w2506<'t>(value: &'t Node, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if path_keys(ctx).any(|k| FUNCTIONS.contains(&k.as_str())) {
        return Vec::new();
    }
    let Some(name) = str_of(value) else { return Vec::new() };
    let Some(ty) = TPL.with(|t| t.borrow().parameters.as_ref().and_then(|p| p.iter().rev().find(|(n, _)| *n == name).map(|(_, t)| t.clone()))) else { return Vec::new() };
    let allowed = ["AWS::EC2::Image::Id", "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>"];
    if !PARAMETER_TYPES.contains(&ty.as_str()) || ty.contains("List<") || ty.contains("CommaDelimitedList") || allowed.contains(&ty.as_str()) {
        return Vec::new();
    }
    let mut e = VError::new(format!("{} is not one of ['AWS::EC2::Image::Id', 'AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>']", crate::load::py_repr(&ty)));
    e.keyword = Some("enum".into());
    e.rule = Some("W2506");
    e.path_override = Some(Box::new([key_seg("Parameters"), key_seg(&name), key_seg("Type")]));
    vec![e]
}

/// The rules registered for a `cfnLint` keyword, in cfn-lint's order.
pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if OFF.with(|o| *o.borrow()) != 0 {
        return Vec::new();
    }
    let mut out = crate::rules_policy::cfn_lint(keyword, inst, ctx);
    let mut add = |id: &'static str, errs: Vec<VError<'t>>| {
        out.extend(errs.into_iter().map(|mut e| {
            if e.keyword.as_deref() != Some("cfnLint") {
                e.rule.get_or_insert(id);
            }
            e
        }))
    };
    match keyword {
        "Parameters" => {
            add("E2001", e2001(inst, ctx));
            add("E2001", parameter_keywords(inst, ctx));
        }
        "Parameters/*/AllowedPattern" => add("I2003", crate::rules_i2003::check(inst)),
        "Resources/*" => add("W3011", w3011(inst, ctx)),
        "Resources/*/DeletionPolicy" => add("E3035", policy("E3035", inst, ctx)),
        "Resources/*/UpdateReplacePolicy" => add("E3036", policy("E3036", inst, ctx)),
        "Resources/AWS::Lambda::Function/Properties/Runtime" | "Resources/AWS::Serverless::Function/Properties/Runtime" | "Globals/Function/Runtime" => {
            add("E2533", lifecycle(inst, true));
            add("W2531", lifecycle(inst, false));
        }
        "Resources/AWS::S3::Bucket/Properties" => add("W3045", w3045(inst)),
        "Resources/AWS::ECS::Service/Properties" if reported("E3049") => add("E3049", e3049(inst, ctx)),
        "cfnParameter" if reported("W4001") => add("W4001", w4001(inst)),
        "Resources/AWS::CodePipeline::Pipeline/Properties/Stages/*/Actions/*" => {
            if reported("E3702") {
                add("E3702", e3702(inst, ctx));
            }
            if reported("E3703") {
                add("E3703", e3703(inst, ctx));
            }
        }
        "Resources/AWS::EC2::VPC/Properties" if reported("E3059") => add("E3059", e3059(inst, ctx)),
        "Resources/AWS::ApiGateway::RestApi/Properties/Body" | "Resources/AWS::ApiGateway::RestApi/Properties/BodyS3Location" if reported("W3660") => add("W3660", w3660(ctx)),
        "Resources/AWS::Lambda::Function/Properties/SnapStart/ApplyOn" | "Resources/AWS::Serverless::Function/Properties/SnapStart/ApplyOn" if reported("W2530") => add("W2530", w2530(inst, ctx)),
        "Resources/AWS::CloudFront::Distribution/Properties/DistributionConfig/Aliases/*" => add("E3013", e3013(inst, ctx)),
        "Resources/AWS::Route53::RecordSet/Properties" | "Resources/AWS::Route53::RecordSetGroup/Properties/RecordSets/*" => add("E3023", e3023(inst, ctx)),
        "Resources/AWS::EC2::SecurityGroup/Properties/SecurityGroupIngress/*"
        | "Resources/AWS::EC2::SecurityGroup/Properties/SecurityGroupEgress/*"
        | "Resources/AWS::EC2::SecurityGroupEgress/Properties"
        | "Resources/AWS::EC2::SecurityGroupIngress/Properties" => add("E3687", e3687(inst, ctx)),
        k if TEMPLATED.contains(&k) => add("W3002", w3002(inst, ctx)),
        _ => {}
    }
    for id in batch_ids(keyword) {
        add(id, batch(id, inst, ctx));
    }
    out
}

#[cfg(test)]
mod tests {
    //! `tests/keyword/expected.txt` is cfn-lint 1.61.0's output for these rules on the same files (an isolated user).
    use super::*;

    #[test]
    fn keyword_templates_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keyword");
        let expected = std::fs::read_to_string(dir.join("expected.txt")).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.ends_with(".yaml")).collect();
        names.sort();
        let mut got = Vec::new();
        for name in &names {
            let t = crate::load::load(&std::fs::read_to_string(dir.join(name)).unwrap()).ok().flatten().unwrap();
            for f in crate::rules::run(&t).iter().filter(|f| PROVEN.contains(&f.rule)) {
                got.push(format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message));
            }
        }
        got.sort();
        let mut want: Vec<&str> = expected.lines().collect();
        want.sort_unstable();
        assert_eq!(got, want);
    }

    /// `tests/keyword2/expected.txt`: cfn-lint 1.61.0 (an isolated user) on the same files, the second batch's rules only.
    /// A rule the gate keeps `off` is silent: its lines are left out of the comparison.
    #[test]
    fn second_batch_matches_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keyword2");
        let on = on();
        // missed.txt: cfn-lint's lines the port leaves silent (W1011 through `Ref` to a parameter)
        let missed = std::fs::read_to_string(dir.join("missed.txt")).unwrap();
        let mut want: Vec<String> = std::fs::read_to_string(dir.join("expected.txt")).unwrap().lines().filter(|l| on.iter().any(|id| l.contains(&format!(":{id}:"))) && !missed.lines().any(|m| m == *l)).map(String::from).collect();
        let mut got = Vec::new();
        for name in ["b1.yaml", "c1.yaml", "s1.yaml", "v1.yaml"] {
            let t = crate::load::load(&std::fs::read_to_string(dir.join(name)).unwrap()).ok().flatten().unwrap();
            for f in crate::rules::run(&t).iter().filter(|f| on.contains(&f.rule)) {
                got.push(format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message));
            }
        }
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(on.len() >= 17, "the gate lost rules: {on:?}");
    }

    /// `tests/keyword3/expected.txt`: cfn-lint 1.61.0 (an isolated user, snip52) on every file there, rules of this module
    /// the gate keeps on (E3005 through the condition solver: `AllowedValues`, NAND, `yes` as a bool, unknown names).
    #[test]
    fn conditional_rules_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keyword3");
        let on = on();
        let keep = |l: &str| on.iter().any(|id| l.contains(&format!(":{id}:")));
        let mut want: Vec<String> = std::fs::read_to_string(dir.join("expected.txt")).unwrap().lines().filter(|l| keep(l)).map(String::from).collect();
        let mut got = Vec::new();
        let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".yaml") || n.ends_with(".json")).collect();
        names.sort();
        for name in names {
            let t = crate::load::load(&std::fs::read_to_string(dir.join(&name)).unwrap()).ok().flatten().unwrap();
            for f in crate::rules::run(&t).iter().filter(|f| keep(&format!(":{}:", f.rule))) {
                got.push(format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message));
            }
        }
        got.sort();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn lifecycle_follows_the_dates_of_the_table() {
        // nodejs4.3: deprecated 2020-03-05, creation blocked 2020-02-03, update blocked 2020-03-05
        let row = runtime("nodejs4.3").unwrap();
        assert!(!due(row, false, "2020-03-05") && due(row, true, "2020-03-05") && !due(row, true, "2020-03-04"));
        // python3.9: deprecated 2025-12-15, creation blocked 2027-07-29, update blocked 2027-08-31
        let row = runtime("python3.9").unwrap();
        assert!(!due(row, false, "2025-12-14") && due(row, false, "2025-12-15") && due(row, false, "2027-07-28"));
        assert!(!due(row, false, "2027-07-29") && !due(row, true, "2027-08-30") && due(row, true, "2027-08-31"));
        // dotnet9 has no block at all, and dotnet10 no successor
        assert!(due(runtime("dotnet9").unwrap(), false, "2027-01-01") && !due(runtime("dotnet9").unwrap(), true, "2099-01-01"));
        assert!(deprecated_message("dotnet10", runtime("dotnet10").unwrap()).ends_with("updating to None"));
        assert_eq!(today().len(), 10);
    }

    #[test]
    fn ip_addresses_follow_python() {
        // the record schemas' `format: ipv4` / `ipv6` (src/formats.rs)
        let is_ipv4 = |x: &str| matches!(crate::formats::check("ipv4", x, ""), crate::formats::Verdict::Valid);
        let is_ipv6 = |x: &str| matches!(crate::formats::check("ipv6", x, ""), crate::formats::Verdict::Valid);
        for ok in ["0.0.0.0", "255.255.255.255", "1.2.3.4"] {
            assert!(is_ipv4(ok), "{ok}");
        }
        for bad in ["", "1.2.3", "01.2.3.4", "1.2.3.256", "1.2.3.4.5", " 1.2.3.4", "1..3.4", "+1.2.3.4", "1.2.3.-4", "1.2.3.4\n"] {
            assert!(!is_ipv4(bad), "{bad}");
        }
        for ok in ["::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "::ffff:1.2.3.4", "1::8", "ABCD:ef01::1"] {
            assert!(is_ipv6(ok), "{ok}");
        }
        for bad in ["", ":", "1::2::3", "fe80::1%eth0", "12345::1", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "g::1", "1:2:3:4:5:6:7:8:9", "1.2.3.4", "1:2:3:4:5:6:7::8", "::1.2.3"] {
            assert!(!is_ipv6(bad), "{bad}");
        }
    }
}
