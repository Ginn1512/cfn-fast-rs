//! Rules that read one section of the template on their own (`match(self, cfn)`): the `ContextRuleMixin` family of
//! `rules/metadata` (I4010, W4011), and the informational rules of level I (I3100, I3042). Level I and experimental
//! rules reach the output only when the command line asks for them (`-c I`, `-e`); the caller's filter does that.
//!
//! The rules here are silent on what they do not follow: a SAM transform (the original sees the template the SAM
//! translator wrote), a YAML merge key, `configure_rules` (it changes their settings).
use crate::graph::sval;
use crate::load::{Kind, Node, Pos, py_str};
use crate::rules::{Finding, PathSeg, seg_key};
use crate::schema::{Py, py};

/// Rules proven on every yardstick.
pub const PROVEN: &[&str] = &[
    "I4010", "W4011", "I3100", "I3042", "E6010", "I6010", "E7010", "I7010", "E6011", "I6011", "E7002", "I7002", "E2011", "I2011",
    "E1003", "I1003", "I3010", "I3012", "W2010", "E2529", "E3050", "I2530", "W4012", "E2010", "I2010",
];
/// Ported, reported only with `CFNRS_UNPROVEN`.
pub const UNPROVEN: &[&str] = &[];

fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

const CONTEXT_KEY: &str = "com.aws.cloudformation.Context";
const CONTEXT_DISPLAY: &str = "Metadata.com.aws.cloudformation.Context";

fn mentions(n: &Node, word: &str) -> bool {
    match &n.kind {
        Kind::Scalar { value, .. } => value.contains(word),
        Kind::Seq(s) => s.iter().any(|v| mentions(v, word)),
        Kind::Map(m) => m.iter().any(|(k, v)| mentions(k, word) || mentions(v, word)),
    }
}

/// `str(x)` of a loaded value.
fn text(n: &Node) -> String {
    sval(n).map(str::to_string).unwrap_or_else(|| py_str(n))
}

/// Where cfn-lint puts a match (`get_location_yaml`): the key (or list item) at the end of `path`; where the path
/// does not go on, the deepest key on the way that is written in the text (the key of a short-form tag such as
/// `!Sub` is not); 1:1 when there is none.
pub(crate) fn locate(t: &Node, path: &[Step]) -> (Pos, Pos) {
    loc(t, path).unwrap_or((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 }))
}

fn written(k: &Node) -> bool {
    let Some(text) = crate::graph::kstr(k).filter(|s| s.starts_with("Fn::") || *s == "Ref") else { return true };
    let len = text.chars().count();
    k.start.line == k.end.line && (k.end.col - k.start.col == len || k.end.col - k.start.col == len + 2)
}

fn loc(n: &Node, path: &[Step]) -> Option<(Pos, Pos)> {
    let Some((first, rest)) = path.split_first() else { return Some((n.start, n.end)) };
    let entry = match first {
        Step::Key(k) => n.entries().iter().rev().find(|(x, _)| x.py_key().is_some() && x.py_key() == k.py_key()),
        Step::Name(name) => n.entries().iter().rev().find(|(x, _)| sval(x) == Some(name)),
        Step::Index(i) => {
            let v = n.items().get(*i).filter(|_| n.is_seq())?;
            return if rest.is_empty() { Some((v.start, v.end)) } else { loc(v, rest) };
        }
    };
    let (k, v) = entry?;
    let here = written(k).then_some((k.start, k.end));
    if rest.is_empty() { here } else { loc(v, rest).or(here) }
}

#[derive(Clone, Copy)]
pub(crate) enum Step<'t> {
    Key(&'t Node),
    Name(&'t str),
    Index(usize),
}

fn seg(s: &Step) -> PathSeg {
    match s {
        Step::Key(k) => seg_key(k),
        Step::Name(n) => (*n).into(),
        Step::Index(i) => (*i).into(),
    }
}

fn found<'t>(t: &'t Node, rule: &'static str, path: &[Step<'t>], message: String) -> Finding {
    let (start, end) = locate(t, path);
    Finding { path: Some(path.iter().map(seg).collect()), parent: None, rule, message, start, end }
}

/// The runner drops a match at `Resources/<name>/...` when that resource lists the rule in its own `ignore_checks`
/// (unless the template makes the rule mandatory).
fn suppressed(t: &Node, rule: &str, resource: &Node) -> bool {
    let config = |n: &Node| -> Option<Node> { n.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).cloned() };
    let text = |n: &Node| n.as_str().map(str::to_string);
    if config(t).and_then(|c| c.get("mandatory_checks").cloned()).is_some_and(|m| m.items().iter().filter_map(text).any(|p| rule.starts_with(&p))) {
        return false;
    }
    resource.is_map() && crate::rules_misc::has_type(resource) && config(resource).and_then(|c| c.get("ignore_checks").cloned()).is_some_and(|l| l.items().iter().filter_map(text).any(|x| x == rule))
}

/// `Template.is_cdk_template()`.
fn is_cdk(t: &Node) -> bool {
    let Some(r) = t.get("Resources").filter(|r| r.is_map()) else { return false };
    r.entries().iter().filter(|(_, v)| v.is_map()).any(|(k, v)| {
        v.get("Type").and_then(Node::as_str) == Some("AWS::CDK::Metadata")
            || text(k) == "CDKMetadata"
            || v.get("Metadata").is_some_and(|m| m.is_map() && m.entries().iter().any(|(x, _)| sval(x) == Some("aws:cdk:path")))
    })
}

/// `_is_incidental`: LogRetention, CDK provider-framework handlers, the AwsCustomResource singleton.
fn incidental(id: &str) -> bool {
    let provider = id.match_indices("Providerframework").any(|(i, _)| id[..i].chars().next_back().is_some_and(|c| c.is_ascii_lowercase()));
    id.starts_with("LogRetention")
        || provider
        || ["frameworkonEvent", "frameworkisComplete", "frameworkonTimeout"].iter().any(|w| id.contains(w))
        || id == "AWS679f53fac002430cb0da5b7982bd2287"
        || id == "AWS679f53fac002430cb0da5b7982bd2287\n"
}

/// `_get_context`: the resource's Context block (any shape).
fn context(resource: &Node) -> Option<&Node> {
    resource.get("Metadata").filter(|m| m.is_map())?.entries().iter().rev().find(|(k, _)| sval(k) == Some(CONTEXT_KEY)).map(|(_, v)| v)
}

/// `_primary_resources`: `(logical id, key, resource)` of every resource that is not incidental.
fn primary(t: &Node) -> Vec<(String, &Node, &Node)> {
    crate::rules_misc::resources(t).into_iter().map(|(k, v)| (text(k), k, v)).filter(|(id, _, _)| !incidental(id)).collect()
}

const LOW_VALUE: [&str; 7] = ["AWS::IAM::Policy", "AWS::Lambda::Permission", "AWS::Logs::LogGroup", "AWS::Logs::LogStream", "AWS::S3::BucketPolicy", "AWS::SNS::TopicPolicy", "AWS::SQS::QueuePolicy"];

/// `get_directives` for one resource: its `ignore_checks` ids. `None` where the original raises (a `cfn-lint` or
/// `config` that is not a mapping, an id that cannot be a dict key): the rule then reports nothing.
fn directives(r: &Node) -> Option<Vec<String>> {
    let Some(m) = r.get("Metadata").filter(|m| m.is_map()) else { return Some(Vec::new()) };
    let Some(c) = m.get("cfn-lint") else { return Some(Vec::new()) };
    let c = if c.is_map() { c.get("config") } else { return None };
    let Some(c) = c else { return Some(Vec::new()) };
    let l = if c.is_map() { c.get("ignore_checks") } else { return None };
    let Some(l) = l else { return Some(Vec::new()) };
    let ids: Vec<&Node> = match &l.kind {
        Kind::Seq(s) => s.iter().collect(),
        Kind::Map(m) => m.iter().map(|(k, _)| k).collect(),
        _ if matches!(py(l), Py::Str(_)) => return Some(Vec::new()),
        _ => return None,
    };
    ids.into_iter().map(|x| if x.is_map() || x.is_seq() { None } else { Some(text(x)) }).collect()
}

/// I4010: the template, or a resource that matters to its architecture, has no Context block.
fn i4010(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    for (_, r) in crate::rules_misc::resources(t) {
        directives(r)?;
    }
    let ty = |r: &Node| r.get("Type").and_then(Node::as_str).map(str::to_string);
    let mut missing = Vec::new();
    for (id, key, r) in primary(t) {
        let kind = ty(r);
        if kind.as_deref().is_some_and(|k| LOW_VALUE.contains(&k) || k.ends_with("::MODULE")) {
            continue;
        }
        if context(r).is_none() && !directives(r)?.iter().any(|x| x == "I4010") {
            missing.push((id, key, r));
        }
    }
    let meta = t.get("Metadata");
    let has = meta.is_some_and(|m| m.is_map() && m.entries().iter().any(|(k, _)| sval(k) == Some(CONTEXT_KEY)));
    if missing.len() >= 2 && !has {
        out.push(found(t, "I4010", &[Step::Name("Metadata")], format!("This template is missing a top-level {CONTEXT_DISPLAY} block describing its architecture. Add top-level {CONTEXT_DISPLAY} and set 'arch' to a concise summary of the template's high-level resource and data flow. Add 'must' as a list only for known cross-cutting constraints; otherwise omit it. Do not guess or invent constraints.")));
    }
    if let Some((_, key, r)) = missing.first() {
        if suppressed(t, "I4010", r) {
            return Some(());
        }
        let summary = missing.iter().map(|(id, _, r)| format!("{id} ({})", r.get("Type").map(text).unwrap_or_else(|| "unknown type".into()))).collect::<Vec<_>>().join(", ");
        let message = format!("These architecture-relevant resources are missing {CONTEXT_DISPLAY}: {summary}. For each listed resource, add {CONTEXT_DISPLAY}. Set 'why' to the resource's purpose or design rationale. If the rationale is not documented, set trust to {{src: infer, conf: low, note: \"rationale not documented\"}} instead of guessing. Add 'must' as a list only for known constraints whose violation would break the system; otherwise omit it. Leave unlisted resources unchanged.");
        out.push(found(t, "I4010", &[Step::Name("Resources"), Step::Key(key)], message));
    }
    Some(())
}

/// W4011: a Context block with no 'why' and no low-confidence trust block.
fn w4011(t: &Node, out: &mut Vec<Finding>) {
    for (id, key, r) in primary(t) {
        let Some(c) = context(r).filter(|c| c.is_map()) else { continue };
        let why = c.entries().iter().rev().find(|(k, _)| sval(k) == Some("why")).map(|(_, v)| v);
        let has_why = why.is_some_and(|w| matches!(py(w), Py::Str(s) if !s.trim().is_empty()));
        let trust = c.entries().iter().rev().find(|(k, _)| sval(k) == Some("trust")).map(|(_, v)| v);
        let low = trust.is_some_and(|tr| tr.is_map() && tr.entries().iter().rev().find(|(k, _)| sval(k) == Some("conf")).is_some_and(|(_, v)| matches!(py(v), Py::Str(s) if s == "low")));
        if has_why || low || suppressed(t, "W4011", r) {
            continue;
        }
        let message = format!("{id}: {CONTEXT_DISPLAY} has no 'why'. Add 'why': purpose + notable choices, telegraphic style (e.g. \"buffer order events async; FIFO rejected (throughput > ordering)\") -- or set trust to {{src: infer, conf: low, note: \"rationale not documented\"}}. Never restate the Type/logical id/property values.");
        out.push(found(t, "W4011", &[Step::Name("Resources"), Step::Key(key), Step::Name("Metadata"), Step::Name(CONTEXT_KEY)], message));
    }
}

/// W4012 `ContextSchemaViolation`: every Context block against `other/metadata/context.json` (schema v1), in the
/// rule's own words. The `oneOf` of a `ref` entry is not followed (silent there).
fn w4012(t: &Node, out: &mut Vec<Finding>) {
    for (id, key, r) in primary(t) {
        let Some(c) = context(r).filter(|c| !matches!(py(c), Py::None)) else { continue };
        if !suppressed(t, "W4012", r) {
            context_block(t, c, true, &[Step::Name("Resources"), Step::Key(key), Step::Name("Metadata"), Step::Name(CONTEXT_KEY)], &id, out);
        }
    }
    let Some((_, m)) = section_any(t, "Metadata").filter(|(_, m)| m.is_map()) else { return };
    if let Some((_, c)) = m.entries().iter().rev().find(|(k, _)| sval(k) == Some(CONTEXT_KEY)) {
        context_block(t, c, false, &[Step::Name("Metadata"), Step::Name(CONTEXT_KEY)], "Template", out);
    }
}

/// `_schema_findings` for one block (`resource`: `ResourceContext`, else `TemplateContext`).
fn context_block<'t>(t: &'t Node, block: &'t Node, resource: bool, base: &[Step<'t>], loc: &str, out: &mut Vec<Finding>) {
    const RES: [&str; 6] = ["deps", "must", "mutability", "mutable", "trust", "why"];
    const TPL: [&str; 4] = ["arch", "must", "owner", "ref"];
    const LEVEL: [&str; 4] = ["must-never-change", "change-with-constraints", "review-required", "free-to-tune"];
    // a value without a source position (not a string, list or mapping, or a key that is not a string) is placed at
    // its parent, as cfn-lint's location lookup does
    let mut push = |extra: &[Step<'t>], message: String| {
        let mut e = extra.to_vec();
        while let Some(&last) = e.last() {
            let bare = match last {
                Step::Key(k) => !matches!(py(k), Py::Str(_)),
                Step::Index(_) => {
                    let n = walk_steps(block, &e);
                    !n.is_map() && !n.is_seq() && !matches!(py(n), Py::Str(_))
                }
                Step::Name(_) => false,
            };
            if !bare {
                break;
            }
            e.pop();
        }
        out.push(found(t, "W4012", &[base, &e].concat(), message));
    };
    if !block.is_map() {
        let m = format!("{loc}: 'Context' does not match expected shape. Expected a mapping of Context fields, got a scalar/list. Fix the field to match the expected shape: object.");
        return push(&[], m);
    }
    let (allowed, other, level) = if resource { (&RES[..], &TPL[..], "template") } else { (&TPL[..], &RES[..], "resource") };
    let name = |k: &'t Node| sval(k).filter(|_| matches!(py(k), Py::Str(_)));
    for (k, _) in block.entries() {
        match name(k) {
            Some(n) if allowed.contains(&n) => {}
            Some(n) if other.contains(&n) && !allowed.contains(&n) => push(&[Step::Key(k)], format!("{loc}: '{n}' belongs at {level} level. Move the field to the correct level. Template level: {}. Resource level: {}.", TPL.join(", "), RES.join(", "))),
            _ => push(&[Step::Key(k)], format!("{loc}: '{}' is not a recognized Context field. Remove it or use one of: {}.", pstr(k), allowed.join(", "))),
        }
    }
    // the errors of `StandardValidator` on the block; `additionalProperties` at depth <= 1 is left to the loop above
    let field = |p: &[Step<'t>]| p.iter().map(|s| match s { Step::Key(k) => pstr(k), Step::Name(n) => (*n).to_string(), Step::Index(i) => i.to_string() }).collect::<Vec<_>>().join(".");
    let mut errs: Vec<(Vec<Step<'t>>, bool, String)> = Vec::new();
    let not_type = |v: &Node, ty: &str| format!("{} is not of type '{ty}'", py(v).repr());
    let is_str = |v: &Node| matches!(py(v), Py::Str(_));
    let enumerated = |errs: &mut Vec<(Vec<Step<'t>>, bool, String)>, p: Vec<Step<'t>>, v: &'t Node, values: &[&str]| {
        if !(is_str(v) && sval(v).is_some_and(|s| values.contains(&s))) {
            errs.push((p.clone(), true, values.join(", ")));
        }
        if !is_str(v) {
            errs.push((p, false, not_type(v, "string")));
        }
    };
    let get = |n: &'t Node, k: &str| n.entries().iter().rev().find(|(x, _)| name(x) == Some(k)).map(|(x, v)| (x, v));
    for f in allowed {
        let Some((k, v)) = get(block, f) else { continue };
        let at = vec![Step::Key(k)];
        match *f {
            "why" | "arch" | "owner" if !is_str(v) => errs.push((at, false, not_type(v, "string"))),
            "deps" | "must" | "ref" if !v.is_seq() => errs.push((at, false, not_type(v, "array"))),
            "deps" | "must" => {
                for (i, x) in v.items().iter().enumerate().filter(|(_, x)| !is_str(x)) {
                    errs.push((vec![Step::Key(k), Step::Index(i)], false, not_type(x, "string")));
                }
            }
            "mutable" => enumerated(&mut errs, at, v, &LEVEL),
            "mutability" | "trust" if !v.is_map() => errs.push((at, false, not_type(v, "object"))),
            "mutability" => {
                for (mk, mv) in v.entries() {
                    enumerated(&mut errs, vec![Step::Key(k), Step::Key(mk)], mv, &LEVEL);
                }
            }
            "trust" => {
                for p in ["cite", "conf", "note", "src"] {
                    let Some((pk, pv)) = get(v, p) else { continue };
                    let at = vec![Step::Key(k), Step::Key(pk)];
                    match p {
                        "conf" => enumerated(&mut errs, at, pv, &["high", "medium", "low"]),
                        "src" => enumerated(&mut errs, at, pv, &["authored", "comment", "commit", "infer"]),
                        _ if !is_str(pv) => errs.push((at, false, not_type(pv, "string"))),
                        _ => {}
                    }
                }
                for p in ["src", "conf"].into_iter().filter(|p| get(v, p).is_none()) {
                    errs.push((at.clone(), false, format!("'{p}' is a required property")));
                }
                for (x, _) in v.entries().iter().filter(|(x, _)| name(x).is_some_and(|n| !["cite", "conf", "note", "src"].contains(&n))) {
                    errs.push((vec![Step::Key(k), Step::Key(x)], false, format!("Additional properties are not allowed ({} was unexpected)", py(x).repr())));
                }
            }
            _ => {}
        }
    }
    for (p, is_enum, detail) in errs {
        let Step::Key(top) = p[0] else { continue };
        let f = field(&p);
        let message = if is_enum {
            format!("{loc}: '{f}' value '{}' is not a recognized value. Use one of the allowed values: {detail}.", pstr(walk_steps(block, &p)))
        } else {
            let expected = match sval(top).unwrap_or_default() {
                "trust" => "object with required 'src' and 'conf'".to_string(),
                "mutable" => format!("one of: {}", LEVEL.join(", ")),
                "deps" | "must" => "array of strings".to_string(),
                "ref" => "array of ref entries (each a URI string or {at, has?, scope?} object)".to_string(),
                "mutability" => "mapping of property name to mutability level".to_string(),
                _ => "string".to_string(),
            };
            format!("{loc}: '{f}' does not match expected shape. {detail}. Fix the field to match the expected shape: {expected}.")
        };
        push(&p, message);
    }
}

/// Python's `str()` of a value: a string as it is, anything else as its repr.
fn pstr(n: &Node) -> String {
    match py(n) {
        Py::Str(_) => sval(n).unwrap_or_default().to_string(),
        p => p.repr(),
    }
}

/// The node at the end of `path` (keys and indices) under `n`.
fn walk_steps<'t>(n: &'t Node, path: &[Step<'t>]) -> &'t Node {
    path.iter().fold(n, |at, s| match s {
        Step::Key(k) => at.entries().iter().find(|(x, _)| std::ptr::eq(x, *k)).map_or(at, |(_, v)| v),
        Step::Index(i) => at.items().get(*i).unwrap_or(at),
        Step::Name(_) => at,
    })
}

/// The previous instance generations of I3100: `(^|\.)([cmr][1-3]|cc2|cg1|cr1|g2|hi1|hs1|i2|t1)($|\.)`.
fn previous_generation(s: &str) -> bool {
    let old = |p: &str| matches!(p, "cc2" | "cg1" | "cr1" | "g2" | "hi1" | "hs1" | "i2" | "t1") || (p.len() == 2 && matches!(p.as_bytes()[0], b'c' | b'm' | b'r') && matches!(p.as_bytes()[1], b'1'..=b'3'));
    let parts: Vec<&str> = s.split('.').collect();
    let last = parts.len() - 1;
    // Python's `$` also matches before a final line break
    parts.iter().enumerate().any(|(i, p)| old(p) || (i == last && p.strip_suffix('\n').is_some_and(old)))
}

const I3100_FLAT: [(&str, &str); 8] = [
    ("AWS::AutoScaling::LaunchConfiguration", "InstanceType"), ("AWS::EC2::CapacityReservation", "InstanceType"), ("AWS::EC2::Host", "InstanceType"), ("AWS::EC2::Instance", "InstanceType"),
    ("AWS::RDS::DBInstance", "DBInstanceClass"), ("AWS::ElastiCache::CacheCluster", "CacheNodeType"), ("AWS::ElastiCache::GlobalReplicationGroup", "CacheNodeType"), ("AWS::ElastiCache::ReplicationGroup", "CacheNodeType"),
];
const I3100_NESTED: [(&str, &str); 5] = [
    ("AWS::EC2::EC2Fleet", "FleetLaunchTemplateOverridesRequest"), ("AWS::EC2::LaunchTemplate", "LaunchTemplateData"), ("AWS::EC2::SpotFleet", "SpotFleetLaunchSpecification"),
    ("AWS::OpenSearchService::Domain", "ClusterConfig"), ("AWS::Elasticsearch::Domain", "ElasticsearchClusterConfig"),
];

/// `d.get(key, default)` of a Python mapping: `Err` where `d` is not a mapping (the original raises).
fn get<'t>(d: Option<&'t Node>, key: &str) -> Result<Option<&'t Node>, &'static str> {
    match d {
        None => Ok(None),
        Some(n) if n.is_map() => Ok(n.entries().iter().rev().find(|(k, _)| sval(k) == Some(key)).map(|(_, v)| v)),
        Some(n) => Err(crate::rules_solo::type_name(n)),
    }
}

/// I3100: an instance type of a previous generation. `Err` is the type whose `.get` raised: `match` builds a list, so
/// cfn-lint drops every I3100 match and prints E0002 (off by default, the rule still runs).
fn i3100(t: &Node, out: &mut Vec<Finding>) -> Result<(), &'static str> {
    let all = crate::rules_misc::resources(t);
    let typed = |ty: &'static str| all.clone().into_iter().filter(move |(_, v)| v.get("Type").and_then(Node::as_str) == Some(ty));
    for (ty, prop) in I3100_FLAT {
        for (k, r) in typed(ty) {
            let v = get(get(Some(r), "Properties")?, prop)?;
            if let Some(v) = v.and_then(|v| if let Py::Str(s) = py(v) { Some(s.to_string()) } else { None }).filter(|s| previous_generation(s)) {
                out.push(found(t, "I3100", &[Step::Name("Resources"), Step::Key(k), Step::Name("Properties"), Step::Name(prop)], format!("Upgrade previous generation instance type: {v}")));
            }
        }
    }
    for (ty, top) in I3100_NESTED {
        for (k, r) in typed(ty) {
            let v = get(get(get(Some(r), "Properties")?, top)?, "InstanceType")?;
            if let Some(v) = v.and_then(|v| if let Py::Str(s) = py(v) { Some(s.to_string()) } else { None }).filter(|s| previous_generation(s)) {
                out.push(found(t, "I3100", &[Step::Name("Resources"), Step::Key(k), Step::Name("Properties"), Step::Name(top), Step::Name("InstanceType")], format!("Upgrade previous generation instance type: {v}")));
            }
        }
    }
    Ok(())
}

/// One part of an ARN in the I3042 regex: `(\$\{[^:\r\n]*::[^:\r\n]*}|[^:\s]*)`, then `:` when `colon`. Returns the
/// group and the end of what matched (after the colon), trying the alternatives in order as Python does.
fn arn_part(s: &[char], i: usize, colon: bool) -> Option<(String, usize)> {
    let run = |from: usize, stop: &dyn Fn(char) -> bool| (from..s.len()).find(|&j| stop(s[j])).unwrap_or(s.len());
    let crlf = |c: char| c == ':' || c == '\r' || c == '\n';
    // `${X::Y}`
    if s.get(i) == Some(&'$') && s.get(i + 1) == Some(&'{') {
        let x = run(i + 2, &crlf);
        if s.get(x) == Some(&':') && s.get(x + 1) == Some(&':') {
            let y = run(x + 2, &crlf);
            // the greedy `[^:\r\n]*` gives back characters until a `}` (followed by `:` when one must follow)
            let mut e = y;
            while e > x + 2 {
                if s[e - 1] == '}' && (!colon || s.get(e) == Some(&':')) {
                    return Some((s[i..e].iter().collect(), if colon { e + 1 } else { e }));
                }
                e -= 1;
            }
        }
    }
    let e = run(i, &|c| c == ':' || c.is_whitespace());
    if colon && s.get(e) != Some(&':') {
        return None;
    }
    Some((s[i..e].iter().collect(), if colon { e + 1 } else { e }))
}

/// `re.findall` of the I3042 ARN regex: (partition, region, account) of every ARN in `text`.
fn arns(text: &str) -> Vec<[String; 3]> {
    let s: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= s.len() {
        if s[i..i + 4] == ['a', 'r', 'n', ':'] {
            let hit = (|| {
                let (p, j) = arn_part(&s, i + 4, true)?;
                let k = (j..s.len()).find(|&k| s[k] == ':' || s[k].is_whitespace()).unwrap_or(s.len());
                if k == j || s.get(k) != Some(&':') {
                    return None;
                }
                let (r, j) = arn_part(&s, k + 1, true)?;
                let (a, j) = arn_part(&s, j, false)?;
                Some(([p, r, a], j))
            })();
            if let Some((g, end)) = hit {
                out.push(g);
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    out
}

/// I3042 `_match_values`: every ARN in a string under an `Fn::Sub`, with the path to that string.
fn arn_values<'t>(n: &'t Node, path: &mut Vec<Step<'t>>, sub: usize, out: &mut Vec<(Vec<Step<'t>>, [String; 3])>) {
    match &n.kind {
        Kind::Map(m) => {
            for (k, v) in m {
                path.push(Step::Key(k));
                arn_values(v, path, sub + usize::from(sval(k) == Some("Fn::Sub") && matches!(py(k), Py::Str(_))), out);
                path.pop();
            }
        }
        Kind::Seq(items) => {
            for (i, v) in items.iter().enumerate() {
                path.push(Step::Index(i));
                arn_values(v, path, sub, out);
                path.pop();
            }
        }
        Kind::Scalar { .. } => {
            if let (Py::Str(s), true) = (py(n), sub > 0) {
                for g in arns(&s) {
                    out.push((path.clone(), g));
                }
            }
        }
    }
}

/// I3042: an ARN under `Fn::Sub` with a hard-coded partition.
fn i3042(t: &Node, out: &mut Vec<Finding>) {
    let mut found_values = Vec::new();
    for section in ["Resources", "Globals"] {
        if let Some((_, v)) = t.entries().iter().rev().find(|(k, _)| sval(k) == Some(section)) {
            arn_values(v, &mut Vec::new(), 0, &mut found_values);
        }
    }
    for (path, g) in found_values {
        let p = &g[0];
        let ok = p.is_empty() || p == "\n" || p.starts_with('*') || p.starts_with("${AWS::Partition}") || p.strip_prefix("${").and_then(|r| r.find('}').map(|e| &r[..e])).is_some_and(|w| !w.is_empty() && w.chars().all(|c| c.is_alphanumeric() || c == '_'));
        let (Some(first), false) = (path.first(), ok) else { continue };
        let Step::Key(name) = first else { continue };
        let mut full = vec![Step::Name("Resources")];
        full.extend(path.iter().copied());
        // the runner keeps one of two matches with the same position and message
        let f = found(t, "I3042", &full, format!("ARN in Resource {} contains hardcoded Partition in ARN or incorrectly placed Pseudo Parameters", text(name)));
        if !out.iter().any(|g| g.rule == f.rule && g.start == f.start && g.end == f.end && g.message == f.message) {
            out.push(f);
        }
    }
}

/// Run the rules of this module that are on. `template` is the template as written, `t` the one the rules run on.
/// `rules/jsonschema/MaxProperties.py` and `PropertyNames.py` on the section schemas (`other/{outputs,mappings,
/// parameters}/configuration.json`, the template's `Resources`): E6010/I6010, E7010/I7010, E6011/I6011, E7002/I7002,
/// E2011/I2011, I3010, I3012, and E1003/I1003 on `Description`. A key that is not a string counts but matches no
/// pattern and has no length. Silent on `Fn::ForEach` templates (keys the expansion made).
fn limits(t: &Node, out: &mut Vec<Finding>) {
    let section = |name: &str| t.entries().iter().rev().find(|(k, _)| sval(k) == Some(name)).filter(|(_, v)| v.is_map());
    if let Some((k, d)) = section_any(t, "Description").filter(|(_, d)| matches!(py(d), Py::Str(_))) {
        let s = sval(d).unwrap_or("");
        let len = s.chars().count();
        if len > 1024 {
            if reported("E1003") {
                out.push(found(t, "E1003", &[Step::Key(k)], format!("expected maximum length: 1024, found: {len}")));
            }
        } else if len as f64 > 1024.0 * 0.9 && reported("I1003") {
            out.push(found(t, "I1003", &[Step::Key(k)], format!("{} is approaching the max length of 1024", crate::load::py_repr(s))));
        }
    }
    if let Some((k, v)) = section("Resources") {
        let count = v.entries().len() as f64;
        if count <= 500.0 && count / 500.0 > 0.9 && reported("I3010") {
            out.push(found(t, "I3010", &[Step::Key(k)], format!("{} is approaching the limit of 500 properties", py_repr_path(&[Step::Key(k)]))));
        }
        for (name, _) in v.entries() {
            let Py::Str(_) = py(name) else { continue };
            let s = sval(name).unwrap_or("");
            let len = s.chars().count() as f64;
            if len <= 255.0 && len / 255.0 > 0.9 && reported("I3012") {
                out.push(found(t, "I3012", &[Step::Key(k), Step::Key(name)], format!("{} is approaching the max length of 255", crate::load::py_repr(s))));
            }
        }
    }
    // `re.search` with `$` also matches before a final newline
    let pattern = |k: &Node, extra: &str| {
        if !matches!(py(k), Py::Str(_)) {
            return false;
        }
        let s = sval(k).unwrap_or("");
        let s = s.strip_suffix('\n').unwrap_or(s);
        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    let mut max_props = |path: &[Step], n: &Node, rules: (&'static str, &'static str)| {
        let count = n.entries().len() as f64;
        let shown = py_repr_path(path);
        if count / 200.0 > 1.0 {
            if reported(rules.0) {
                out.push(found(t, rules.0, path, format!("{shown} has more than 200 properties")));
            }
        } else if count / 200.0 > 0.9 && reported(rules.1) {
            out.push(found(t, rules.1, path, format!("{shown} is approaching the limit of 200 properties")));
        }
    };
    let mut names: Vec<(Vec<Step>, &Node, (&'static str, &'static str))> = Vec::new();
    if let Some((k, v)) = section("Parameters") {
        max_props(&[Step::Key(k)], v, ("E2010", "I2010"));
    }
    if let Some((k, v)) = section("Outputs") {
        max_props(&[Step::Key(k)], v, ("E6010", "I6010"));
        names.push((vec![Step::Key(k)], v, ("E6011", "I6011")));
    }
    if let Some((k, v)) = section("Parameters") {
        names.push((vec![Step::Key(k)], v, ("E2011", "I2011")));
    }
    if let Some((k, v)) = section("Mappings") {
        names.push((vec![Step::Key(k)], v, ("E7002", "I7002")));
        for (mk, m) in v.entries().iter().filter(|(mk, m)| pattern(mk, "") && m.is_map()) {
            max_props(&[Step::Key(k), Step::Key(mk)], m, ("E7010", "I7010"));
            for (kk, kv) in m.entries().iter().filter(|(kk, kv)| pattern(kk, ".-") && kv.is_map()) {
                max_props(&[Step::Key(k), Step::Key(mk), Step::Key(kk)], kv, ("E7010", "I7010"));
                names.push((vec![Step::Key(k), Step::Key(mk), Step::Key(kk)], kv, ("E7002", "I7002")));
            }
        }
    }
    for (path, n, (rule, near)) in names {
        for (name, _) in n.entries() {
            let Py::Str(_) = py(name) else { continue };
            let s = sval(name).unwrap_or("");
            let len = s.chars().count() as f64;
            let mut at = path.clone();
            at.push(Step::Key(name));
            if len / 255.0 > 1.0 {
                if reported(rule) {
                    out.push(found(t, rule, &at, format!("{} is longer than 255", crate::load::py_repr(s))));
                }
            } else if len / 255.0 > 0.9 && reported(near) {
                out.push(found(t, near, &at, format!("{} is approaching the max length of 255", crate::load::py_repr(s))));
            }
        }
    }
}

/// W2010 `NoEcho` (on `Ref`, and the `${Name}` of `Fn::Sub`): a parameter with `NoEcho` named in a resource's
/// `Metadata`, the template's `Metadata` or `Outputs`. The match is at the `Ref` under the function.
fn w2010(t: &Node, out: &mut Vec<Finding>) {
    let Some((_, params)) = section_any(t, "Parameters").filter(|(_, p)| p.is_map()) else { return };
    // with whether the `Ref` that `Fn::Sub` builds for `${Name}` (schema type string) gets to W2010: cfn-lint's Ref
    // stops at "is not of type 'string'" first when the parameter's type is not a scalar one (pc_74)
    let secret: Vec<(&str, bool)> = params
        .entries()
        .iter()
        .filter(|(_, p)| p.is_map() && p.get("Type").is_some_and(|x| matches!(py(x), Py::Str(_))))
        .filter(|(_, p)| p.get("NoEcho").is_some_and(|x| matches!(py(x), Py::Bool(true)) || matches!(py(x), Py::Str(_)) && matches!(sval(x), Some("true" | "True"))))
        .filter_map(|(k, p)| Some((sval(k)?, p.get("Type").and_then(sval).is_some_and(crate::fn_schema::single_type))))
        .collect();
    if secret.is_empty() {
        return;
    }
    fn walk<'t>(n: &'t Node, path: &mut Vec<Step<'t>>, secret: &[(&str, bool)], hits: &mut Vec<(Vec<Step<'t>>, String)>) {
        match &n.kind {
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Ref") => {
                if let Some(p) = sval(&m[0].1).filter(|p| matches!(py(&m[0].1), Py::Str(_)) && secret.iter().any(|(s, _)| s == p)) {
                    let mut at = path.clone();
                    at.push(Step::Key(&m[0].0));
                    hits.push((at, p.to_string()));
                }
            }
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::Sub") => {
                let v = &m[0].1;
                let (text, vars) = match &v.kind {
                    Kind::Scalar { .. } => (Some(v), None),
                    Kind::Seq(s) if s.len() == 2 => (Some(&s[0]), Some(&s[1])),
                    _ => (None, None),
                };
                // cfn-lint 1.61.0 reads the names of the list form's text without W2010 (snip43/noecho.yaml)
                let text = text.filter(|_| vars.is_none());
                let s = text.filter(|x| matches!(py(x), Py::Str(_))).and_then(sval).unwrap_or("");
                let mut rest = s;
                while let Some(i) = rest.find("${") {
                    rest = &rest[i + 2..];
                    let Some(j) = rest.find('}') else { break };
                    let name = &rest[..j];
                    if !name.starts_with('!') && secret.contains(&(name, true)) && !vars.is_some_and(|v| v.get(name).is_some()) {
                        let mut at = path.clone();
                        at.push(Step::Key(&m[0].0));
                        hits.push((at, name.to_string()));
                    }
                }
                if let Some(v) = vars.filter(|v| v.is_map()) {
                    path.push(Step::Key(&m[0].0));
                    path.push(Step::Index(1));
                    walk(v, path, secret, hits);
                    path.truncate(path.len() - 2);
                }
            }
            // `Fn::Join` checks its arguments by position: [0] the delimiter (a string: anything else fails its type and
            // is not walked), [1] the list. With one argument the list sits at [0] and its `Ref`s are never reached
            // (Linux lot 3016 lo/004785)
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::Join") => {
                if let Some(list) = m[0].1.items().get(1).filter(|_| m[0].1.is_seq()) {
                    path.push(Step::Key(&m[0].0));
                    path.push(Step::Index(1));
                    walk(list, path, secret, hits);
                    path.truncate(path.len() - 2);
                }
            }
            Kind::Map(m) => {
                for (k, v) in m {
                    path.push(Step::Key(k));
                    walk(v, path, secret, hits);
                    path.pop();
                }
            }
            Kind::Seq(s) => {
                for (i, v) in s.iter().enumerate() {
                    path.push(Step::Index(i));
                    walk(v, path, secret, hits);
                    path.pop();
                }
            }
            Kind::Scalar { .. } => {}
        }
    }
    let mut hits = Vec::new();
    let mut where_: Vec<(usize, &str)> = Vec::new();
    if let Some((rk, resources)) = section_any(t, "Resources").filter(|(_, r)| r.is_map()) {
        // only through the patternProperties '^[a-zA-Z0-9]+$' of Resources (`$` also before a final newline, pc_70)
        let named = |k: &Node| sval(k).map(|n| n.strip_suffix('\n').unwrap_or(n)).is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric()));
        for (name, r) in resources.entries().iter().filter(|(k, r)| r.is_map() && named(k)) {
            if let Some((mk, m)) = r.entries().iter().rev().find(|(k, _)| sval(k) == Some("Metadata")).map(|(k, v)| (k, v)) {
                walk(m, &mut vec![Step::Key(rk), Step::Key(name), Step::Key(mk)], &secret, &mut hits);
                where_.push((hits.len(), "in resource metadata"));
            }
        }
    }
    // the template's own `Metadata` is not validated with functions (snip43/noecho.yaml): Outputs only
    if let Some((k, v)) = section_any(t, "Outputs") {
        walk(v, &mut vec![Step::Key(k)], &secret, &mut hits);
        where_.push((hits.len(), "in 'Outputs'"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut from = 0;
    for (to, place) in where_ {
        for (path, p) in &hits[from..to] {
            let f = found(t, "W2010", path, format!("Don't use 'NoEcho' parameter {} {place}", crate::load::py_repr(p)));
            if seen.insert((f.start.line, f.start.col, f.message.clone())) {
                out.push(f);
            }
        }
        from = to;
    }
}

/// The resources of type `ty` (`cfn.get_resources(ty)`): `(key, resource)`.
fn of_type<'t>(t: &'t Node, ty: &str) -> Vec<(&'t Node, &'t Node)> {
    let Some((_, r)) = section_any(t, "Resources").filter(|(_, r)| r.is_map()) else { return Vec::new() };
    r.entries().iter().filter(|(_, v)| v.is_map() && v.get("Type").and_then(sval) == Some(ty)).map(|(k, v)| (k, v)).collect()
}

fn prop<'t>(n: &'t Node, k: &str) -> Option<(&'t Node, &'t Node)> {
    n.entries().iter().rev().find(|(x, _)| sval(x) == Some(k)).map(|(x, v)| (x, v))
}

/// E2529 `EventsLogGroupName`: more than 5 subscription filters on one log group; the sixth is reported. Groups with a
/// resource `Condition` (the original counts per scenario) are left out.
/// A SAM function, the id of one of its `CloudWatchLogs` events, whether the function has a `Condition`.
type SamEvent<'t> = (&'t Node, &'t Node, bool);

fn e2529(t: &Node, out: &mut Vec<Finding>) {
    let mut groups: Vec<(String, Vec<(&Node, bool)>)> = Vec::new();
    for (name, r) in of_type(t, "AWS::Logs::SubscriptionFilter") {
        let Some((_, props)) = prop(r, "Properties").filter(|(_, p)| p.is_map()) else { continue };
        let key = prop(props, "LogGroupName").map_or_else(|| "None".to_string(), |(_, v)| py(v).repr());
        let conditional = r.get("Condition").is_some_and(|c| matches!(py(c), Py::Str(_)));
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, g)) => g.push((name, conditional)),
            None => groups.push((key, vec![(name, conditional)])),
        }
    }
    // then the `CloudWatchLogs` events of SAM functions, which inherit the function's `Condition`
    let mut events: Vec<(String, Vec<SamEvent<'_>>)> = Vec::new();
    for (name, r) in of_type(t, "AWS::Serverless::Function") {
        let Some((_, props)) = prop(r, "Properties").filter(|(_, p)| p.is_map()) else { continue };
        let Some((_, evs)) = prop(props, "Events").filter(|(_, e)| e.is_map()) else { continue };
        let conditional = r.get("Condition").is_some_and(|c| matches!(py(c), Py::Str(_)));
        for (id, ev) in evs.entries() {
            let ty = prop(ev, "Type").filter(|(_, x)| ev.is_map() && matches!(py(x), Py::Str(_))).and_then(|(_, x)| sval(x));
            let Some((_, ep)) = prop(ev, "Properties").filter(|(_, p)| ty == Some("CloudWatchLogs") && p.is_map()) else { continue };
            let Some((_, lg)) = prop(ep, "LogGroupName").filter(|(_, v)| !matches!(py(v), Py::None)) else { continue };
            let key = py(lg).repr();
            if !groups.iter().any(|(k, _)| *k == key) {
                groups.push((key.clone(), Vec::new()));
            }
            match events.iter_mut().find(|(k, _)| *k == key) {
                Some((_, g)) => g.push((name, id, conditional)),
                None => events.push((key, vec![(name, id, conditional)])),
            }
        }
    }
    let Some((rk, _)) = section_any(t, "Resources") else { return };
    for (key, g) in groups {
        let ev = events.iter().find(|(k, _)| *k == key).map(|(_, e)| e.as_slice()).unwrap_or_default();
        if g.len() + ev.len() <= 5 || g.iter().any(|e| e.1) || ev.iter().any(|e| e.2) {
            continue;
        }
        let path = match g.get(5) {
            Some(&(name, _)) => vec![Step::Key(rk), Step::Key(name), Step::Name("Properties"), Step::Name("LogGroupName")],
            None => {
                let (name, id, _) = ev[5 - g.len()];
                vec![Step::Key(rk), Step::Key(name), Step::Name("Properties"), Step::Name("Events"), Step::Key(id), Step::Name("Properties"), Step::Name("LogGroupName")]
            }
        };
        out.push(found(t, "E2529", &path, "You can only have 5 Subscription Filters per CloudWatch Log Group".into()));
    }
}

/// E3050 `RefWithPath`: a CodeBuild `ServiceRole` that is a `Ref` to a resource whose `Path` is not `/`. The `Ref`s
/// are found as `cfn.check_value` finds them through `get_values`: the value itself, each branch of an `Fn::If`
/// (nested too, `Ref: AWS::NoValue` skipped), each item of a list (tests/e3050/values.yaml).
fn e3050(t: &Node, out: &mut Vec<Finding>) {
    let Some((rk, resources)) = section_any(t, "Resources").filter(|(_, r)| r.is_map()) else { return };
    let raise = |out: &mut Vec<Finding>, what: String| {
        let e = crate::rules_solo::raised("E3050", what);
        if !out.iter().any(|f| f.rule == "E0002" && f.message == e.message) {
            out.push(e);
        }
    };
    let unhashable = |n: &Node| format!("unhashable type: '{}'", if n.is_seq() { "list_node" } else { "dict_node" });
    'resources: for (name, r) in of_type(t, "AWS::CodeBuild::Project") {
        let Some((pk, props)) = prop(r, "Properties").filter(|(_, p)| p.is_map()) else { continue };
        let Some((sk, role)) = prop(props, "ServiceRole") else { continue };
        let mut values = Vec::new();
        if let Err(what) = get_values(role, Vec::new(), false, &mut values) {
            raise(out, what);
            continue;
        }
        // the matches of one resource are lost when `check_ref` raises on a later value
        let mut mine = Vec::new();
        for (steps, value) in values {
            let [(refk, target)] = value.entries() else { continue };
            if !value.is_map() || sval(refk) != Some("Ref") {
                continue;
            }
            // `resources.get(value, {})` hashes the `Ref`'s value
            if target.is_map() || target.is_seq() {
                raise(out, unhashable(target));
                continue 'resources;
            }
            let Some(target) = sval(target).filter(|_| matches!(py(target), Py::Str(_))) else { continue };
            // `cfn.get_resources()` keeps only the resources whose `Type` is not None
            let Some((_, res)) = prop(resources, target).filter(|(_, v)| v.is_map() && prop(v, "Type").is_some_and(|(_, ty)| !matches!(py(ty), Py::None))) else { continue };
            // `.get("Properties", {}).get("Path")` raises on a `Properties` that is not a mapping (Linux lot 3022 lo/007538)
            let p = match prop(res, "Properties") {
                None => continue,
                Some((_, p)) if p.is_map() => p,
                // the language extensions transform drops null values first (as for I3100)
                Some((_, p)) if matches!(py(p), Py::None) && crate::fn_schema::lang_ext() => continue,
                Some((_, p)) => {
                    raise(out, format!("'{}' object has no attribute 'get'", crate::rules_solo::type_name(p)));
                    continue 'resources;
                }
            };
            let Some((_, path)) = prop(p, "Path") else { continue };
            // `if not iam_path: return` then `iam_path != "/"` and `'{}'.format(iam_path)`: any truthy value that is not
            // "/", a function included (`{"Fn::Cidr": [...]}`, corpus/mut/005679.json), shown by Python's `str()`
            let v = py(path);
            let truthy = match &v {
                Py::None => false,
                Py::Bool(b) => *b,
                Py::Int(i) => *i != 0,
                Py::Float(f) => *f != 0.0,
                Py::Str(s) => !s.is_empty(),
                Py::List(l) => !l.is_empty(),
                Py::Dict(d) => !d.is_empty(),
                _ => true,
            };
            if !truthy || matches!(&v, Py::Str(s) if s == "/") {
                continue;
            }
            let mut at = vec![Step::Key(rk), Step::Key(name), Step::Key(pk), Step::Key(sk)];
            at.extend(steps);
            at.push(Step::Key(refk));
            let f = found(t, "E3050", &at, format!("When using a Ref to IAM resource the Path must be '/'.  Switch to GetAtt if the Path has to be '{}'.", v.str()));
            // two branches whose `Ref` has no place of its own (`!Ref` in a short-form `!If`) land on the same key:
            // the runner keeps a match once per place and message
            if !mine.iter().any(|m: &Finding| m.start == f.start && m.end == f.end && m.message == f.message) {
                mine.push(f);
            }
        }
        out.extend(mine);
    }
}

/// `Template.get_values(obj, key)` for the value `value` of `key`, as (steps below the key, value). `nested` is a call
/// made for a branch of `Fn::If`, whose `None` result `matches.extend` raises on.
fn get_values<'t>(value: &'t Node, steps: Vec<Step<'t>>, nested: bool, out: &mut Vec<(Vec<Step<'t>>, &'t Node)>) -> Result<(), String> {
    if matches!(py(value), Py::None) {
        return if nested { Err("'NoneType' object is not iterable".into()) } else { Ok(()) };
    }
    let no_value = |n: &Node| matches!(n.entries(), [(k, v)] if sval(k) == Some("Ref") && matches!(py(v), Py::Str(s) if s == "AWS::NoValue"));
    match &value.kind {
        Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::If") => {
            let mut branches = Vec::new();
            let mut at = steps;
            at.push(Step::Key(&m[0].0));
            condition_values(&m[0].1, at, &mut branches);
            for (s, v) in branches {
                get_values(v, s, true, out)?;
            }
        }
        Kind::Map(_) if no_value(value) => {}
        Kind::Map(_) => out.push((steps, value)),
        Kind::Seq(items) => {
            for (i, item) in items.iter().enumerate() {
                let mut at = steps.clone();
                at.push(Step::Index(i));
                match &item.kind {
                    Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::If") => {
                        at.push(Step::Key(&m[0].0));
                        condition_values(&m[0].1, at, out);
                    }
                    Kind::Map(_) if no_value(item) => {}
                    _ => out.push((at, item)),
                }
            }
        }
        _ => out.push((steps, value)),
    }
    Ok(())
}

/// `Template.get_condition_values`: the two values of an `Fn::If` (`[condition, true, false]`), nested `Fn::If`
/// followed, `Ref: AWS::NoValue` left out.
fn condition_values<'t>(args: &'t Node, steps: Vec<Step<'t>>, out: &mut Vec<(Vec<Step<'t>>, &'t Node)>) {
    let items = args.items();
    if !args.is_seq() || items.len() != 3 {
        return;
    }
    for (i, item) in items.iter().enumerate().skip(1) {
        let mut at = steps.clone();
        at.push(Step::Index(i));
        match &item.kind {
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Fn::If") => {
                at.push(Step::Key(&m[0].0));
                condition_values(&m[0].1, at, out);
            }
            Kind::Map(m) if m.len() == 1 && sval(&m[0].0) == Some("Ref") && matches!(py(&m[0].1), Py::Str(s) if s == "AWS::NoValue") => {}
            _ => out.push((at, item)),
        }
    }
}

/// I2530 (child of E2530 `SnapStartSupported`): a Java 11+ function without `SnapStart`, at `SnapStart/ApplyOn`.
fn i2530(t: &Node, out: &mut Vec<Finding>) {
    const SNAP: [&str; 32] = [
        "us-east-2", "us-east-1", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-7", "ap-south-1",
        "ap-south-2", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2",
        "eu-west-1", "eu-west-2", "eu-south-1", "eu-south-2", "eu-west-3", "eu-north-1", "me-south-1", "me-central-1", "il-central-1", "mx-central-1", "sa-east-1",
    ];
    if !crate::providers::cli_regions().iter().all(|r| SNAP.contains(&r.as_str())) {
        return;
    }
    let Some((rk, _)) = section_any(t, "Resources") else { return };
    // cfn-lint 1.63 also reads `AWS::Serverless::Function` (as written, Globals folded in)
    let mut fns = of_type(t, "AWS::Lambda::Function");
    fns.extend(of_type(t, "AWS::Serverless::Function"));
    fns.sort_by_key(|(k, _)| (k.start.line, k.start.col));
    for (name, r) in fns {
        let Some((pk, props)) = prop(r, "Properties").filter(|(_, p)| p.is_map()) else { continue };
        let runtime = prop(props, "Runtime").map(|(_, v)| v);
        let snap = prop(props, "SnapStart").map(|(_, v)| v);
        if [runtime, snap].iter().flatten().any(|v| mentions(v, "Fn::If") || mentions(v, "AWS::NoValue")) || snap.is_some_and(|s| !matches!(py(s), Py::None) && !(s.is_map() && s.entries().is_empty())) {
            continue;
        }
        let Some(rt) = runtime.filter(|v| matches!(py(v), Py::Str(_))).and_then(sval) else { continue };
        if !rt.starts_with("java") || rt == "java8" || rt == "java8.al2" {
            continue;
        }
        let at = [Step::Key(rk), Step::Key(name), Step::Key(pk), Step::Name("SnapStart"), Step::Name("ApplyOn")];
        out.push(found(t, "I2530", &at, format!("{} runtime should consider using 'SnapStart'", crate::load::py_repr(rt))));
    }
}

/// A `Transform` that is the SAM one alone (a string or a list of it): cfn-lint 1.61.0 only folds the `Globals` in.
pub(crate) fn sam_only(x: &Node) -> bool {
    let sam = |n: &Node| matches!(py(n), Py::Str(s) if s == "AWS::Serverless-2016-10-31");
    sam(x) || (x.is_seq() && !x.items().is_empty() && x.items().iter().all(sam))
}

/// The last top-level entry named `name`, whatever its value.
fn section_any<'t>(t: &'t Node, name: &str) -> Option<(&'t Node, &'t Node)> {
    t.entries().iter().rev().find(|(k, _)| sval(k) == Some(name)).map(|(k, v)| (k, v))
}

/// `repr(validator.context.path.path_string)`.
fn py_repr_path(path: &[Step]) -> String {
    let parts: Vec<String> = path.iter().map(|s| match s {
        Step::Key(k) => text(k),
        Step::Name(n) => (*n).to_string(),
        Step::Index(i) => i.to_string(),
    }).collect();
    crate::load::py_repr(&parts.join("/"))
}

pub fn run(template: &Node, t: &Node, out: &mut Vec<Finding>) {
    if !crate::transform::applies(template) {
        limits(t, out);
        if template.get("Transform").is_none_or(sam_only) && t.get("Metadata").and_then(|m| m.get("cfn-lint")).is_none() {
            if reported("W2010") {
                w2010(t, out);
            }
            if reported("E2529") {
                e2529(t, out);
            }
            if reported("E3050") {
                e3050(t, out);
            }
            if reported("I2530") {
                i2530(t, out);
            }
        }
    }
    // the rules read the SAM resources as written: cfn-lint 1.61.0 lists `AWS::Serverless::*` types
    let sam = template.get("Transform").is_some_and(|x| mentions(x, "AWS::Serverless"));
    let t = if sam { template } else { t };
    let config = t.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config"));
    if config.and_then(|c| c.get("configure_rules")).is_some_and(|c| mentions(c, "I4010") || mentions(c, "W4011") || mentions(c, "W4012")) {
        return;
    }
    let mut found = Vec::new();
    match i3100(t, &mut found) {
        Ok(()) if reported("I3100") => out.extend(found),
        Ok(()) => {}
        // the language extensions transform drops null values first (PC lot 202 lo/004908: `Properties: null`)
        Err("NoneType") if crate::fn_schema::lang_ext() => {}
        Err(ty) => out.push(crate::rules_solo::raised("I3100", format!("'{ty}' object has no attribute 'get'"))),
    }
    if reported("I3042") && !sam {
        i3042(t, out);
    }
    if !is_cdk(t) {
        if reported("I4010") {
            let mut found = Vec::new();
            if i4010(t, &mut found).is_some() {
                out.extend(found);
            }
        }
        if reported("W4012") {
            w4012(t, out);
        }
        if reported("W4011") {
            w4011(t, out);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (probes in snip37).
    use super::*;
    use crate::load::load;

    pub(super) fn lint(text: &str, rule: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        run(&t, &t, &mut out);
        out.iter().filter(|f| f.rule == rule).map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message.chars().take(60).collect::<String>())).collect()
    }

    #[test]
    fn incidental_ids() {
        assert!(incidental("LogRetentionaae0aa3c"));
        assert!(incidental("MyProviderframeworkonEventX"));
        assert!(incidental("aProviderframework") && !incidental("AProviderframework"));
        assert!(!incidental("Bucket"));
    }

    #[test]
    fn previous_generations_and_arns_as_python_reads_them() {
        assert!(previous_generation("db.t1.micro") && previous_generation("m1.small") && previous_generation("t1\n"));
        assert!(!previous_generation("t3.micro") && !previous_generation("m10.large"));
        assert_eq!(arns("arn:aws:sns:us-east-1:123456789012:T"), [["aws".to_string(), "us-east-1".into(), "123456789012".into()]]);
        assert_eq!(arns("arn:${AWS::Partition}:iam::${AWS::AccountId}:role/x")[0][0], "${AWS::Partition}");
    }

    #[test]
    fn cfn_lint_lines_on_the_same_text() {
        // cfn-lint 1.61.0 -c I -e (corpus/templates/bad/hard_coded_arn_properties.yaml, line 9; previous_generation_instances.yaml)
        let y = "Resources:\n  S3BadBucket:\n    Type: AWS::SNS::Topic\n    Properties:\n      Subscription:\n        - Topic: !Sub arn:aws:sns:us-east-1:123456789012:TestTopic\n  I:\n    Type: AWS::EC2::Instance\n    Properties:\n      InstanceType: m1.small\n";
        assert_eq!(lint(y, "I3042"), ["6:11:6:16:ARN in Resource S3BadBucket contains hardcoded Partition in "]);
        assert_eq!(lint(y, "I3100"), ["10:7:10:19:Upgrade previous generation instance type: m1.small"]);
        assert_eq!(lint(y, "I4010").len(), 2);
        assert!(lint(&format!("{y}  CDKMetadata:\n    Type: AWS::CDK::Metadata\n"), "I4010").is_empty());
    }

    #[test]
    fn section_limits_follow_the_section_schemas() {
        // shapes of corpus/cases/{E6010,I6010,E2011,I2011,E7010}.yaml, answered by cfn-lint 1.61.0
        let outputs = |n: usize| format!("Outputs:\n{}", (0..n).map(|i| format!("  O{i}: {{Value: x}}\n")).collect::<String>());
        assert_eq!(lint(&outputs(201), "E6010"), ["1:1:1:8:'Outputs' has more than 200 properties"]);
        assert_eq!(lint(&outputs(181), "I6010"), ["1:1:1:8:'Outputs' is approaching the limit of 200 properties"]);
        assert!(lint(&outputs(180), "I6010").is_empty());
        let param = |n: usize| format!("Parameters:\n  {}: {{Type: String}}\n", "P".repeat(n));
        assert!(lint(&param(256), "E2011")[0].starts_with("2:3:2:259:'PPP"));
        assert_eq!(lint(&param(230), "I2011").len(), 1);
        assert!(lint(&param(229), "I2011").is_empty() && lint(&param(255), "E2011").is_empty());
        let mapping = format!("Mappings:\n  M:\n{}", (0..201).map(|i| format!("    K{i}: {{A: b}}\n")).collect::<String>());
        assert_eq!(lint(&mapping, "E7010"), ["2:3:2:4:'Mappings/M' has more than 200 properties"]);
        // a key that is not a string counts but has no length (cfn-lint 1.61.0, snip43/nonstr.yaml)
        let m200 = format!("Mappings:\n  M:\n{}    1: {{A: b}}\n", (0..200).map(|i| format!("    K{i}: {{A: b}}\n")).collect::<String>());
        assert_eq!(lint(&m200, "E7010"), ["2:3:2:4:'Mappings/M' has more than 200 properties"]);
        let d = |n: usize| format!("Description: {}\n", "y".repeat(n));
        assert_eq!(lint(&d(1100), "E1003"), ["1:1:1:12:expected maximum length: 1024, found: 1100"]);
        assert_eq!(lint(&d(922), "I1003").len(), 1);
        assert!(lint(&d(921), "I1003").is_empty());
    }

    #[test]
    fn w2010_follows_cfn_lint_on_metadata_and_outputs() {
        // snip43/noecho.yaml: cfn-lint 1.61.0 gives exactly these six lines
        let y = "Parameters:\n  P:\n    Type: String\n    NoEcho: \"true\"\n  Q:\n    Type: String\n    NoEcho: True\nConditions:\n  C: !Equals [!Ref AWS::Region, us-east-1]\nMetadata:\n  Top: !Ref P\n  Deep:\n    - Fn::Sub: \"${P}-${Q}-${P}\"\nResources:\n  T:\n    Type: AWS::SNS::Topic\n    Metadata:\n      A:\n        Fn::Sub:\n          - \"${P}${X}\"\n          - X: !Ref Q\n      B: !If [C, !Ref P, x]\n      C: {Ref: Q}\nOutputs:\n  O:\n    Value: !Ref P\n  O2:\n    Value: !Sub \"${Q}\"\n    Export: {Name: !Ref Q}\n";
        let got: Vec<String> = lint(y, "W2010").iter().map(|l| l.split(":Don't").next().unwrap().to_string()).collect();
        assert_eq!(got, ["21:13:21:14", "22:7:22:8", "23:11:23:14", "26:5:26:10", "28:5:28:10", "29:14:29:18"]);
    }

    #[test]
    fn e3050_reads_the_path_of_the_role() {
        let y = "Resources:\n  R:\n    Type: AWS::IAM::Role\n    Properties: {Path: /test/}\n  P:\n    Type: AWS::CodeBuild::Project\n    Properties:\n      ServiceRole: !Ref R\n";
        assert_eq!(lint(y, "E3050"), ["8:7:8:18:When using a Ref to IAM resource the Path must be '/'.  Swit"]);
        assert!(lint(&y.replace("/test/", "/"), "E3050").is_empty());
    }

    #[test]
    fn w4012_matches_cfn_lint_on_every_shape() {
        // tests/ngach59/*.out: cfn-lint 1.61.0 -e (-f parseable, snip59), the W4012 lines
        for (y, want) in [(include_str!("../tests/ngach59/w4012.yaml"), include_str!("../tests/ngach59/w4012.out")), (include_str!("../tests/ngach59/w4012b.yaml"), include_str!("../tests/ngach59/w4012b.out"))] {
            let t = load(y).ok().flatten().unwrap();
            let mut out = Vec::new();
            run(&t, &t, &mut out);
            let mut got: Vec<String> = out.iter().filter(|f| f.rule == "W4012").map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message)).collect();
            got.sort();
            let mut want: Vec<String> = want.lines().map(|l| l.splitn(7, ':').collect::<Vec<_>>()).map(|p| format!("{}:{}:{}:{}:{}", p[1], p[2], p[3], p[4], p[6])).collect();
            want.sort();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn e2529_counts_the_cloudwatch_logs_events_of_sam_functions() {
        // shape of corpus/templates/bad/some_logs_stream_lambda.yaml: cfn-lint 1.61.0 reports the sixth event
        let ev = |i: usize| format!("        E{i}:\n          Type: CloudWatchLogs\n          Properties:\n            LogGroupName: !Ref G\n            FilterPattern: x\n");
        let y = format!("Transform: AWS::Serverless-2016-10-31\nResources:\n  G:\n    Type: AWS::Logs::LogGroup\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n      Events:\n{}", (0..6).map(ev).collect::<String>());
        assert_eq!(lint(&y, "E2529"), ["37:13:37:25:You can only have 5 Subscription Filters per CloudWatch Log "]);
        assert!(lint(&y.replace("  F:\n", "  F:\n    Condition: C\n"), "E2529").is_empty());
    }
}
