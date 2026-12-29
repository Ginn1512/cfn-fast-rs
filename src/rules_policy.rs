//! The IAM policy rules (`rules/resources/iam/Policy.py` and its subclasses): E3510 identity, E3530 trust, E3512
//! resource, E3513 ECR repository policies. Each validates the policy against its own schema, which refers into the
//! shared `policy.json` (`policy#/...`): the two files are joined into one document here, the references rewritten.
//! A policy written as a string is parsed as JSON first (no intrinsic functions inside); text that is not JSON is
//! left alone, like cfn-lint does. Errors inside such a string are reported at the string, as cfn-lint does.
use crate::schema::{Ctx, Inst, Json, VError, Validator, parse_json};
use std::sync::OnceLock;

/// Rules reported by default: 0 extra on all five yardsticks (fixtures, all-rules run, public templates, mutants).
pub const PROVEN: &[&str] = &["E3510", "E3530", "E3512", "E3513"];
/// Ported, reported only with `CFNRS_UNPROVEN`.
pub const UNPROVEN: &[&str] = &[];

const POLICY: &str = include_str!("../data/schemas/other/iam/policy.json");

struct Rule {
    id: &'static str,
    keywords: &'static [&'static str],
    schema: &'static str,
}

const RULES: [Rule; 4] = [
    Rule {
        id: "E3510",
        keywords: &[
            "Resources/AWS::IAM::Group/Properties/Policies/*/PolicyDocument",
            "Resources/AWS::IAM::ManagedPolicy/Properties/PolicyDocument",
            "Resources/AWS::IAM::Policy/Properties/PolicyDocument",
            "Resources/AWS::IAM::Role/Properties/Policies/*/PolicyDocument",
            "Resources/AWS::IAM::User/Properties/Policies/*/PolicyDocument",
            "Resources/AWS::SSO::PermissionSet/Properties/InlinePolicy",
            "Resources/AWS::IAM::UserPolicy/Properties/PolicyDocument",
            "Resources/AWS::IAM::RolePolicy/Properties/PolicyDocument",
            "Resources/AWS::IAM::GroupPolicy/Properties/PolicyDocument",
        ],
        schema: include_str!("../data/schemas/other/iam/policy_identity.json"),
    },
    Rule {
        id: "E3512",
        keywords: &[
            "Resources/AWS::KMS::Key/Properties/KeyPolicy",
            "Resources/AWS::OpenSearchService::Domain/Properties/AccessPolicies",
            "Resources/AWS::S3::BucketPolicy/Properties/PolicyDocument",
            "Resources/AWS::SNS::TopicPolicy/Properties/PolicyDocument",
            "Resources/AWS::SQS::QueuePolicy/Properties/PolicyDocument",
        ],
        schema: include_str!("../data/schemas/other/iam/policy_resource.json"),
    },
    Rule { id: "E3513", keywords: &["Resources/AWS::ECR::Repository/Properties/RepositoryPolicyText"], schema: include_str!("../data/schemas/other/iam/policy_resource_ecr.json") },
    Rule { id: "E3530", keywords: &["Resources/AWS::IAM::Role/Properties/AssumeRolePolicyDocument"], schema: include_str!("../data/schemas/other/iam/policy_trust.json") },
];

pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

/// The rule's static id when it is reported (the engine's filter for errors that carry it), here or in `rules_res2`.
pub fn reported_id(rule: &str) -> Option<&'static str> {
    let res2 = crate::rules_res2::UNPROVEN.iter().chain(crate::rules_res2::PROVEN).find(|r| **r == rule && crate::rules_res2::reported(r));
    UNPROVEN.iter().chain(PROVEN).find(|r| **r == rule && reported(r)).or(res2).copied()
}

/// The rule's schema with `policy.json` under the top-level key `__policy` (a key no keyword reads).
fn joined(rule: &Rule) -> String {
    let policy = POLICY.replace("\"#/", "\"#/__policy/");
    let own = rule.schema.replace("\"policy#/", "\"#/__policy/");
    format!("{{\"__policy\":{policy},{}", &own[1..])
}

fn schema(i: usize) -> &'static Json {
    static S: [OnceLock<Json>; 4] = [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];
    S[i].get_or_init(|| parse_json(&joined(&RULES[i])).expect("embedded schema"))
}

fn clear_path(e: &mut VError) {
    // (json still shows where inside the policy)
    e.json_tail = e.path.iter().map(crate::rules_schema::path_seg).collect();
    e.path.clear();
    e.context.iter_mut().for_each(clear_path);
}

/// The rules registered for a `cfnLint` keyword.
pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(i) = RULES.iter().position(|r| r.keywords.contains(&keyword)) else { return Vec::new() };
    let rule = &RULES[i];
    if !reported(rule.id) {
        return Vec::new();
    }
    let schema = schema(i);
    let sids = if matches!(rule.id, "E3510" | "E3530") { crate::schema::SWAP_NAMED_SIDS } else { 0 };
    let c = Ctx { add_cfn_lint_keyword: false, swaps: ctx.swaps | sids, ..ctx.clone() };
    let mut errs = match inst.as_str() {
        Some(text) => {
            // `json.loads`: anything that is not JSON is skipped
            if parse_json(text).is_err() {
                return Vec::new();
            }
            let Ok(Some(node)) = crate::load::load_root(text) else { return Vec::new() };
            let node: &'t crate::load::Node = Box::leak(Box::new(node));
            let c = Ctx { functions: Vec::new(), path: Vec::new(), ..c };
            let mut errs = Validator::new(schema, &crate::rules_schema::Registry).iter_errors(Inst::of(node), schema, &c);
            errs.iter_mut().for_each(clear_path);
            errs
        }
        None => Validator::new(schema, &crate::rules_schema::Registry).iter_errors(inst, schema, &c),
    };
    errs.retain(|e| !e.unknown);
    let bucket = keyword == "Resources/AWS::S3::BucketPolicy/Properties/PolicyDocument";
    errs.into_iter()
        .filter(|e| !(bucket && e.keyword.as_deref() == Some("uniqueKeys")))
        .map(|e| tag(e, rule.id))
        .collect()
}

/// cfn-lint's `_clean_error`: the rule's own id on every error (and nested error) that has none yet.
fn tag<'t>(mut e: VError<'t>, id: &'static str) -> VError<'t> {
    if e.keyword.as_deref() != Some("cfnLint") {
        e.rule.get_or_insert(id);
    }
    e.context = e.context.into_iter().map(|c| tag(c, id)).collect();
    e
}

/// One service of `Policies.json` (W3037, I3510): actions in file order with the resources they name (`None`: no list
/// or string of `Resources`), and the resource types with their ARN formats.
pub struct Service {
    pub name: &'static str,
    pub actions: Vec<(&'static str, Option<Vec<&'static str>>)>,
    pub resources: Vec<(&'static str, Vec<&'static str>)>,
}

static IAM_PACK: &[u8] = include_bytes!("../data/iam-policies.bin");

/// The service table, decoded on first use (`scripts/dump_keyword_rules.py iam` writes it).
pub fn services() -> &'static [Service] {
    static S: OnceLock<Vec<Service>> = OnceLock::new();
    S.get_or_init(|| {
        let n = u32::from_le_bytes(IAM_PACK[..4].try_into().unwrap()) as usize;
        let raw = crate::lzma::decode_raw(&IAM_PACK[4..], n).expect("embedded IAM table");
        let text: &'static str = Box::leak(String::from_utf8(raw).expect("embedded IAM table").into_boxed_str());
        let mut out: Vec<Service> = Vec::new();
        for line in text.lines() {
            let mut f = line.split('\t');
            match (f.next(), f.next(), f.next(), out.last_mut()) {
                (Some("S"), Some(name), _, _) => out.push(Service { name, actions: Vec::new(), resources: Vec::new() }),
                (Some("A"), Some(a), r, Some(s)) => s.actions.push((a, r.map(|r| r.split('\u{1f}').collect()))),
                (Some("R"), Some(a), r, Some(s)) => s.resources.push((a, r.filter(|r| !r.is_empty()).map(|r| r.split('\u{1f}').collect()).unwrap_or_default())),
                _ => {}
            }
        }
        out
    })
}

fn list_repr<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    format!("[{}]", items.into_iter().map(|s| crate::load::py_repr(s.as_ref())).collect::<Vec<_>>().join(", "))
}

fn py_str(n: &crate::load::Node) -> Option<std::borrow::Cow<'_, str>> {
    match crate::schema::py(n) {
        crate::schema::Py::Str(s) => Some(s),
        _ => None,
    }
}

/// A function wrapped around a value or list item that the scenario solver would have resolved: left silent.
fn holds_if(n: &crate::load::Node) -> bool {
    n.entries().iter().any(|(k, _)| k.as_str() == Some("Fn::If"))
}

/// W3037 `Permissions.validate`: every string action is `service:action` of the table, `*`/`?` as wildcards.
pub fn w3037<'t>(inst: Inst<'t>, ctx: &Ctx<'t>, sam: bool) -> Vec<VError<'t>> {
    if sam {
        return Vec::new();
    }
    let items = if inst.is_seq() { inst.items() } else { vec![inst.node] };
    if items.iter().any(|n| holds_if(n)) {
        return Vec::new();
    }
    let limit = match ctx.cfn_path.get(1).map(|s| &**s) {
        Some("AWS::S3::BucketPolicy") => Some("s3"),
        Some("AWS::SQS::QueuePolicy") => Some("sqs"),
        Some("AWS::SNS::TopicPolicy") => Some("sns"),
        _ => None,
    };
    let mut out = Vec::new();
    for action in items.into_iter().filter_map(py_str) {
        if action == "*" {
            continue;
        }
        let Some((service, permission)) = action.split_once(':') else {
            out.push(VError::new(format!("{} is not a valid action. Must be of the form service:action or '*'", crate::load::py_repr(&action))));
            return out;
        };
        let (service, permission) = (service.to_lowercase(), permission.to_lowercase());
        if let Some(l) = limit.filter(|l| *l != service) {
            out.push(VError::new(format!("{} is not one of {}", crate::load::py_repr(&service), list_repr([l]))));
        }
        let Some(s) = services().iter().find(|s| s.name == service) else {
            out.push(VError::new(format!("{} is not one of {}", crate::load::py_repr(&service), list_repr(services().iter().map(|s| s.name)))));
            continue;
        };
        let known = if permission.contains(['*', '?']) {
            let Ok(re) = crate::pyre::Regex::new(&format!("^{}$", permission.replace('*', ".*").replace('?', "."))) else { return Vec::new() };
            s.actions.iter().any(|(a, _)| re.search(a))
        } else {
            s.actions.iter().any(|(a, _)| *a == permission)
        };
        if !known {
            out.push(VError::new(format!("{} is not one of {}", crate::load::py_repr(&permission), list_repr(s.actions.iter().map(|(a, _)| *a)))));
        }
    }
    out
}

/// W2511 `PolicyVersion.validate`.
pub fn w2511<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    match crate::schema::py(inst.node) {
        crate::schema::Py::Str(s) if s == "2008-10-17" => vec![VError::new("IAM Policy Version should be updated to '2012-10-17'")],
        crate::schema::Py::Date(2008, 10, 17) => vec![VError::new("IAM Policy Version should be updated to '2012-10-17'")],
        _ => Vec::new(),
    }
}

/// E3514 `ResourcePolicyResourceArn.validate`.
pub fn e3514<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(arn) = py_str(inst.node) else { return Vec::new() };
    if ctx.cfn_path.len() < 2 {
        return Vec::new();
    }
    let pattern = if &*ctx.cfn_path[1] == "AWS::S3::BucketPolicy" {
        "^arn:aws[A-Za-z\\-]*?:[^:]+:[^:]*(:(?:\\d{12}|\\*|aws)?:.+|)$"
    } else {
        // cfn-lint 1.64: a `*` partition (`arn:*:...`) passes too
        "^(arn:(aws[A-Za-z\\-]*?|\\*):[^:]+:[^:]*(:(?:\\d{12}|\\*|aws)?:.+|)|\\*)$"
    };
    let re = crate::pyre::Regex::new(pattern).expect("E3514 pattern");
    if re.search(&arn) {
        return Vec::new();
    }
    vec![VError::new(format!("{} does not match {}", crate::load::py_repr(&arn), crate::load::py_repr(pattern)))]
}

/// `cfnlint.helpers.is_function`: a mapping of one key that names a function.
fn function_of(n: &crate::load::Node) -> Option<(String, &crate::load::Node)> {
    if !n.is_map() || n.entries().iter().any(|(k, _)| py_str(k).is_none()) {
        return None;
    }
    let keys: std::collections::BTreeSet<String> = n.entries().iter().filter_map(|(k, _)| py_str(k).map(|k| k.into_owned())).collect();
    if keys.len() != 1 {
        return None;
    }
    let (k, v) = n.entries().last()?;
    let k = py_str(k)?.into_owned();
    crate::schema::FUNCTIONS.contains(&k.as_str()).then_some((k, v))
}

/// `_Arn`: six parts split on the first five `:`, missing ones `*`.
fn arn_parts(s: &str) -> [&str; 6] {
    let mut p = ["*"; 6];
    for (i, x) in s.splitn(6, ':').enumerate() {
        p[i] = x;
    }
    p
}

/// `_Arn.__eq__(self, value)`: `self` the template's ARN, `value` the table's.
fn arn_eq(me: &[&str; 6], v: &[&str; 6]) -> bool {
    for i in 0..5 {
        if me[i] == "*" || ["${Partition}", "${Region}", "${Account}"].contains(&v[i]) {
            continue;
        }
        if me[i] != v[i] {
            return false;
        }
    }
    if me[5] == "*" {
        return true;
    }
    let d = if v[5].contains(':') {
        ':'
    } else if v[5].contains('/') {
        '/'
    } else {
        return true;
    };
    if let Some((x, y)) = me[5].split(d).zip(v[5].split(d)).find(|(x, y)| x != y) {
        return x == "*" || x.starts_with('*') || y.is_empty() || y == ".*" || (x.starts_with(y) && x.contains('*'));
    }
    true
}

fn dyn_ref(s: &str) -> bool {
    static R: OnceLock<crate::pyre::Regex> = OnceLock::new();
    R.get_or_init(|| crate::pyre::Regex::new("^.*{{(resolve:.+)}}.*$").expect("REGEX_DYN_REF")).search(s)
}

fn has_if(n: &crate::load::Node) -> bool {
    n.entries().iter().any(|(k, v)| k.as_str() == Some("Fn::If") || has_if(v)) || n.items().iter().any(has_if)
}

fn is_novalue_ref(n: &crate::load::Node) -> bool {
    function_of(n).is_some_and(|(k, a)| k == "Ref" && a.as_str() == Some("AWS::NoValue"))
}

/// I3510 `StatementResources.validate`: an action of the table that names resource types needs a `Resource` whose
/// ARN matches one of them (the last ARN format of each type, as cfn-lint's loop leaves it). A statement with an
/// `Fn::If` (the condition solver) is left silent.
pub fn i3510<'t>(inst: Inst<'t>, parameters: Option<&[(String, String)]>) -> Vec<VError<'t>> {
    let Some(parameters) = parameters else { return Vec::new() };
    if !inst.is_map() || has_if(inst.node) {
        return Vec::new();
    }
    let node: &'t crate::load::Node = inst.node;
    let value = |key: &str| node.entries().iter().rev().find(|(k, _)| py_str(k).as_deref() == Some(key));
    let list = |v: &'t crate::load::Node| if v.is_seq() { v.items().iter().collect::<Vec<_>>() } else { vec![v] };
    let mut using_fn_arns = false;
    let mut all: Vec<String> = Vec::new();
    for key in ["Resource", "NotResource"] {
        let Some((_, v)) = value(key) else { continue };
        if is_novalue_ref(v) {
            return Vec::new();
        }
        for r in list(v) {
            match py_str(r) {
                Some(s) if dyn_ref(&s) || s == "*" => return Vec::new(),
                Some(s) => all.push(s.into_owned()),
                None => {
                    let Some((k, a)) = function_of(r) else { continue };
                    if k == "Ref" && py_str(a).is_some_and(|p| parameters.iter().any(|(n, _)| *n == p)) {
                        return Vec::new();
                    }
                    using_fn_arns = true;
                }
            }
        }
    }
    let arns: Vec<[&str; 6]> = all.iter().map(|a| arn_parts(a)).collect();
    let Some((_, action_value)) = value("Action") else { return Vec::new() };
    if is_novalue_ref(action_value) {
        return Vec::new();
    }
    let at = value("Resource");
    let mut out = Vec::new();
    for action in list(action_value).into_iter().filter_map(py_str) {
        if action.contains(['*', '?']) {
            continue;
        }
        let Some((service, permission)) = action.split_once(':') else { continue };
        let (service, permission) = (service.to_lowercase(), permission.to_lowercase());
        let Some(s) = services().iter().find(|s| s.name == service) else { continue };
        let Some((_, Some(resources))) = s.actions.iter().find(|(a, _)| *a == permission) else { continue };
        if using_fn_arns {
            continue;
        }
        let mut formats: Option<&Vec<&str>> = None;
        let mut arn: Option<[&str; 6]> = None;
        let mut found = false;
        for r in resources {
            // a resource type missing from the table is a KeyError in cfn-lint: the rule stops
            let Some((_, f)) = s.resources.iter().find(|(n, _)| *n == r.to_lowercase()) else { return Vec::new() };
            formats = Some(f);
            if let Some(last) = f.last() {
                arn = Some(arn_parts(last));
            }
            let Some(a) = arn.as_ref() else { return Vec::new() };
            if arns.iter().any(|me| arn_eq(me, a)) {
                found = true;
                break;
            }
        }
        if found {
            continue;
        }
        // no resource type leaves `arn_formats` unbound (NameError); without a `Resource` key (`NotResource` only)
        // cfn-lint points at the last key of the path that exists: the statement's
        let Some(formats) = formats else { return Vec::new() };
        let mut e = VError::new(format!("action {} requires a resource of {}", crate::load::py_repr(&action), list_repr(formats.iter())));
        e.path.push_back(crate::schema::Seg::Key(at.unwrap_or_else(|| {
            static MISSING: OnceLock<(crate::load::Node, crate::load::Node)> = OnceLock::new();
            MISSING.get_or_init(|| {
                let n = |v: &str| crate::load::Node { kind: crate::load::Kind::Scalar { value: v.into(), plain: false }, start: Default::default(), end: Default::default() };
                (n("Resource"), n(""))
            })
        })));
        out.push(e);
    }
    out
}

#[cfg(test)]
mod tests {
    //! `tests/policy/expected.txt` is cfn-lint 1.61.0's output on `tests/policy/p1.yaml` (snip38/p2.yaml)
    //! for the rules of this module and of `rules_res2`: JSON-string policies, `uniqueKeys` (skipped for S3 bucket
    //! policies), `anyOf` children, E3710 and E3024 (including a function's error inside the tags).
    #[test]
    fn policy_and_resource_rules_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/policy");
        let text = std::fs::read_to_string(dir.join("p1.yaml")).unwrap();
        let t = crate::load::load(&text).ok().flatten().unwrap();
        let mine = [super::PROVEN, crate::rules_res2::PROVEN].concat();
        let got: Vec<String> = crate::rules::run(&t)
            .iter()
            .filter(|f| mine.contains(&f.rule))
            .map(|f| format!("p1.yaml:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
            .collect();
        let mut got = got;
        got.sort();
        let mut want: Vec<String> = std::fs::read_to_string(dir.join("expected.txt")).unwrap().lines().map(String::from).collect();
        want.sort();
        assert_eq!(got, want);
    }

    /// `tests/policy/iam1.txt`: cfn-lint 1.61.0 (`--include-checks I`, snip49) on `iam1.yaml`, the
    /// lines of W2511, W3037, E3514, I3510 and W3701; the IAM table decodes only when a policy action is checked.
    #[test]
    fn iam_rules_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/policy");
        let t = crate::load::load(&std::fs::read_to_string(dir.join("iam1.yaml")).unwrap()).ok().flatten().unwrap();
        // the default run: I3510 (level I) is checked on the line "every rule switched on" of the ledger
        let mine = ["W2511", "W3037", "E3514", "W3701"];
        let mut got: Vec<String> = crate::rules::run(&t)
            .iter()
            .filter(|f| mine.contains(&f.rule))
            .map(|f| format!("iam1.yaml:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
            .collect();
        got.sort();
        let mut want: Vec<String> = std::fs::read_to_string(dir.join("iam1.txt")).unwrap().lines().filter(|l| !l.contains(":I3510:")).map(String::from).collect();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn arns_compare_like_cfn_lint() {
        use super::{arn_eq, arn_parts};
        let table = arn_parts("arn:${Partition}:s3:::.*");
        assert!(arn_eq(&arn_parts("arn:aws:s3:::bucket/key"), &table));
        assert!(!arn_eq(&arn_parts("arn:aws:iam::123:user/x"), &table));
        let user = arn_parts("arn:${Partition}:iam::${Account}:user/.*");
        assert!(arn_eq(&arn_parts("arn:aws:iam::123456789012:user/bob"), &user));
        assert!(!arn_eq(&arn_parts("arn:aws:iam::123456789012:role/bob"), &user));
        assert!(arn_eq(&arn_parts("*"), &user));
    }

    #[test]
    fn joined_schemas_parse() {
        for i in 0..super::RULES.len() {
            let _ = super::schema(i);
        }
    }
}
