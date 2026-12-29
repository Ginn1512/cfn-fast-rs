//! Rules that run on the schema engine: E1001 walks the template with `configuration.json`, and on the way hands each
//! node to the rules registered for its `cfn_path` (cfn-lint's `cfnLint` keyword and rule E1101).
//!
//! A new schema rule is one more [`SchemaRule`] in [`KEYWORD_RULES`]: its id, the paths it is attached to, its schema
//! (embedded JSON, MIT-0 from cfn-lint) and the keywords that report under a child rule (`rule_set`).
use crate::load::{Node, Pos};
use crate::rules::Finding;
use crate::schema::{Py, Ctx, Hooks, Inst, Json, Seg, VError, Validator, key_position, location, parse_json};
use std::sync::OnceLock;

/// The ids this module reports. An error that cfn-lint gives to a rule not listed here is not printed.
pub const IMPLEMENTED: [&str; 3] = ["E1001", "E1005", "E7001"];

/// How a rule's `validate` sets up its validator from the one walking the template.
#[derive(Clone, Copy)]
pub enum Setup {
    /// `CfnLintJsonSchema.validate`: functions cannot be resolved, dynamic references are not looked at.
    Standard,
    /// A rule whose `validate` only turns off strict types (E7001 and other `Configuration` rules).
    Lenient,
}

/// cfn-lint's `CfnLintJsonSchema`: a schema attached to template paths.
pub struct SchemaRule {
    pub id: &'static str,
    /// What replaces each message when only the best error is kept (`shortdesc`).
    pub shortdesc: &'static str,
    pub keywords: &'static [&'static str],
    pub schema: &'static str,
    /// Schema keyword -> child rule that owns its errors.
    pub rule_set: &'static [(&'static str, &'static str)],
    /// Report every error (`all_matches=True`), or only `best_match` with the short description as message.
    pub all_matches: bool,
    pub setup: Setup,
}

pub const KEYWORD_RULES: [SchemaRule; 2] = [
    SchemaRule {
        id: "E1005",
        shortdesc: "Validate Transform configuration",
        keywords: &["Transform"],
        schema: include_str!("../data/schemas/other/transforms/configuration.json"),
        rule_set: &[],
        all_matches: true,
        setup: Setup::Standard,
    },
    SchemaRule {
        id: "E7001",
        shortdesc: "Mappings are appropriately configured",
        keywords: &["Mappings"],
        schema: include_str!("../data/schemas/other/mappings/configuration.json"),
        rule_set: &[("maxProperties", "E7010"), ("propertyNames", "E7002"), ("maxLength", "E7002")],
        all_matches: true,
        setup: Setup::Lenient,
    },
];

/// E1001's own child rules (`JsonSchema.rule_set`): errors from these keywords belong to them, not to E1001.
const E1001_RULE_SET: [(&str, &str); 26] = [
    ("cfnLint", "E1101"),
    ("condition", "E8007"),
    ("dynamicReference", "E1050"),
    ("dynamicReferenceSpaces", "W1053"),
    ("rawPseudoParameter", "W1054"),
    ("fn_and", "E8004"),
    ("fn_base64", "E1021"),
    ("fn_cidr", "E1024"),
    ("fn_equals", "E8003"),
    ("fn_findinmap", "E1011"),
    ("fn_foreach", "E1032"),
    ("fn_getatt", "E1010"),
    ("fn_getazs", "E1015"),
    ("fn_getstackoutput", "E1033"),
    ("fn_if", "E1028"),
    ("fn_importvalue", "E1016"),
    ("fn_join", "E1022"),
    ("fn_length", "E1030"),
    ("fn_not", "E8005"),
    ("fn_or", "E8006"),
    ("fn_select", "E1017"),
    ("fn_split", "E1018"),
    ("fn_sub", "E1019"),
    ("fn_tojsonstring", "E1031"),
    ("format", "E1103"),
    ("ref", "E1020"),
];

fn schemas() -> &'static (Json, Vec<Json>) {
    static S: OnceLock<(Json, Vec<Json>)> = OnceLock::new();
    S.get_or_init(|| {
        let template = parse_json(include_str!("../data/schemas/other/template/configuration.json")).expect("embedded schema");
        (template, KEYWORD_RULES.iter().map(|r| parse_json(r.schema).expect("embedded schema")).collect())
    })
}

fn child(rule_set: &[(&str, &'static str)], keyword: &str) -> Option<&'static str> {
    rule_set.iter().find(|(k, _)| *k == keyword).map(|(_, r)| *r)
}

/// `BaseJsonSchema._clean_error`.
pub(crate) fn clean<'t>(mut e: VError<'t>, rule: &SchemaRule) -> VError<'t> {
    if e.rule.is_none() {
        e.rule = match e.keyword.as_deref().filter(|k| !k.is_empty()) {
            Some(k) => child(rule.rule_set, k).or((!k.starts_with("fn") && k != "ref").then_some(rule.id)),
            None => Some(rule.id),
        };
    }
    e.context = e.context.into_iter().map(|c| clean(c, rule)).collect();
    e
}

/// jsonschema's `relevance`: shallow errors first, anyOf/oneOf last, errors whose type matched last.
fn relevance(e: &VError) -> (isize, bool, bool) {
    let weak = matches!(e.keyword.as_deref(), Some("anyOf" | "oneOf"));
    (-(e.path.len() as isize), !weak, !e.matches_type)
}

/// jsonschema's `best_match`, as `CfnLintJsonSchema._iter_errors` calls it (cfn-lint 1.63): warnings and informational
/// findings of other rules (W1028 for an unreachable branch, W2030 for the value of a parameter...) are not this rule's
/// finding and leave the best match.
pub(crate) fn best_match<'t>(errs: Vec<VError<'t>>, ctx: &Ctx) -> Option<VError<'t>> {
    let mut best = errs.into_iter().filter(|e| !e.is_warning(ctx)).reduce(|a, b| if relevance(&b) > relevance(&a) { b } else { a })?;
    while !best.context.is_empty() {
        let mut ctx = std::mem::take(&mut best.context);
        let first = (0..ctx.len()).reduce(|a, b| if relevance(&ctx[b]) < relevance(&ctx[a]) { b } else { a }).unwrap_or(0);
        let tie = ctx.iter().enumerate().any(|(i, e)| i != first && relevance(e) == relevance(&ctx[first]));
        if tie {
            best.context = ctx;
            return Some(best);
        }
        best = ctx.swap_remove(first);
    }
    Some(best)
}

impl SchemaRule {
    /// `CfnLintJsonSchema.validate` (or the rule's own override, see [`Setup`]).
    pub fn validate<'t>(&self, schema: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
        let c = match self.setup {
            Setup::Standard => Ctx { validate_dynamic_references: false, add_cfn_lint_keyword: false, unresolvable: true, swaps: ctx.swaps | crate::schema::SWAP_PLAIN_TYPE, ..ctx.clone() },
            Setup::Lenient => Ctx { strict_types: false, add_cfn_lint_keyword: false, ..ctx.clone() },
        };
        let errs: Vec<VError> = Validator::new(schema, &Registry).iter_errors(inst, schema, &c).into_iter().filter(|e| !e.unknown).collect();
        if self.all_matches {
            return errs.into_iter().map(|e| clean(e, self)).collect();
        }
        best_match(errs, ctx)
            .map(|mut e| {
                e.message = self.shortdesc.to_string();
                e.context.clear();
                e.rule = Some(self.id);
                e
            })
            .into_iter()
            .collect()
    }
}

/// The rules plugged into the `cfnLint` keyword (cfn-lint's E1101 and its children).
pub struct Registry;

impl Hooks for Registry {
    fn conditions(&self) -> Option<Vec<String>> {
        crate::rules_resources::conditions()
    }

    fn scenarios(&self, names: &[&str], ctx: &Ctx) -> Option<Vec<u32>> {
        crate::rules_resources::scenarios(names, ctx)
    }

    fn fn_ref<'t>(&self, types: &[String], inst: Inst<'t>) -> Vec<VError<'t>> {
        crate::fn_schema::fn_ref(types, inst)
    }

    fn cfn_lint<'t>(&self, keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
        let (_, compiled) = schemas();
        let mut out = crate::rules_resources::cfn_lint(keyword, inst, ctx).unwrap_or_default();
        out.extend(crate::rules_keyword::cfn_lint(keyword, inst, ctx));
        out.extend(crate::fn_schema::cfn_lint(keyword, inst, ctx));
        out.extend(crate::rules_bulk::cfn_lint(keyword, inst, ctx));
        out.extend(crate::rules_e3601::cfn_lint(keyword, inst, ctx));
        for (rule, schema) in KEYWORD_RULES.iter().zip(compiled) {
            if rule.keywords.contains(&keyword) {
                for mut e in rule.validate(schema, inst, ctx) {
                    if e.rule.is_none() && e.keyword.is_none() {
                        e.rule = Some(rule.id);
                    }
                    out.push(e);
                }
            }
        }
        // E2530 raises (see `e2530_raises`): the keyword stops there, so the rules cfn-lint loads after it say nothing
        if matches!(keyword, "Resources/AWS::Lambda::Function/Properties" | "Resources/AWS::Serverless::Function/Properties") {
            // a resolved value: under the `Ref` mapping, or one step into `Fn::Sub`/`Fn::Join`/... (`descend(path=key)`)
            let resolved = matches!(ctx.path.last(), Some(Seg::Key(kv)) if kv.1.is_map() || kv.0.as_str().is_some_and(|k| k.starts_with("Fn::") && k != "Fn::If"));
            if let Some(name) = crate::rules_76::e2530_raises(inst, resolved) {
                out.retain(|e| e.rule.is_none_or(|r| !crate::osmode::loads_after(r, "E2530")));
                let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&format!("'{name}' object has no attribute 'get'"))));
                e.keyword = Some("cfnLint".into());
                out.push(e);
            }
        }
        out
    }
}

/// A step of a finding's path as json shows it.
pub(crate) fn path_seg(s: &Seg) -> crate::rules::PathSeg {
    crate::rules::seg_of(&match s {
        Seg::Key((k, _)) => crate::schema::py(k),
        Seg::Index(i) => Py::Int(*i as i128),
    })
}

/// The finding's path as json shows it, with the error's [`VError::json_tail`] when the path is its own.
fn json_path(full: &[Seg], e: &VError) -> Vec<crate::rules::PathSeg> {
    let mut out: Vec<_> = full.iter().map(path_seg).collect();
    out.extend(if e.path_override.is_none() { &e.json_tail } else { &e.json_below_override }.iter().cloned());
    out
}

/// `BaseJsonSchema._convert_validation_errors_to_matches` and the position lookup of `_rule_match_to_match`.
/// `parent` is the parent match's id, which cfn-lint derives from its content (`Match.id`: an md5 of rule, message
/// and line), so the children of two identical parents are duplicates too.
pub(crate) fn convert(e: &VError, prefix: &[Seg], template: &Node, parent: &Option<(String, usize)>, out: &mut Vec<Finding>) {
    if e.unknown {
        return;
    }
    let rule = e.rule.or_else(|| e.keyword.as_deref().and_then(|k| child(&E1001_RULE_SET, k))).unwrap_or("E1001");
    let over = e.path_override.as_deref().filter(|_| !e.path.is_empty());
    let full: Vec<Seg> = over.map_or_else(|| prefix.iter().copied().chain(e.path.iter().copied()).collect(), <[Seg]>::to_vec);
    let own = match e.path.back().filter(|_| over.is_none()) {
        Some(Seg::Key(entry)) => key_position(entry),
        _ => None,
    };
    let (start, end) = own.or_else(|| location(template, &full)).unwrap_or((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 }));
    let id = Some((format!("[{rule}: {}] ({})", crate::format::short(rule), e.message), start.line));
    if crate::rules_resources::suppressed(template, rule, &full) || crate::rules_keyword::suppressed(template, rule, &full) || crate::fn_schema::suppressed(template, rule, &full) || crate::rules_bulk::suppressed(template, rule, &full) {
    } else if let Some(rule) = IMPLEMENTED.iter().chain(&crate::rules_resources::PROVEN).chain(&crate::rules_resources::UNPROVEN).chain(crate::rules_keyword::PROVEN.iter().chain(crate::rules_keyword::UNPROVEN)).chain(crate::fn_schema::PROVEN.iter().chain(&crate::fn_schema::UNPROVEN)).find(|r| **r == rule && (IMPLEMENTED.contains(r) || crate::rules_resources::reported(r) || crate::rules_keyword::reported(r) || crate::fn_schema::reported(r))).copied().or_else(|| crate::rules_bulk::reported(rule)).or_else(|| crate::rules_policy::reported_id(rule)).or_else(|| crate::rules_fnval::static_id(rule)).or_else(|| crate::rules_e3601::reported(rule)).or_else(|| crate::rules_i2003::reported(rule)) {
        out.push(Finding { path: Some(json_path(&full, e)), parent: parent.clone(), rule, message: e.message.clone(), start, end });
    }
    for c in &e.context {
        convert(c, &full, template, &id, out);
    }
}

/// [`convert`] for a rule of another module (E8003, `Equals.fix_errors` in `Conditions`): same path and position,
/// no children.
pub(crate) fn convert_as(e: &VError, prefix: &[Seg], template: &Node, rule: &'static str, out: &mut Vec<Finding>) {
    let full: Vec<Seg> = prefix.iter().copied().chain(e.path.iter().copied()).collect();
    let own = match e.path.back() {
        Some(Seg::Key(entry)) => key_position(entry),
        _ => None,
    };
    let (start, end) = own.or_else(|| location(template, &full)).unwrap_or((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 }));
    out.push(Finding { path: Some(json_path(&full, e)), parent: None, rule, message: e.message.clone(), start, end });
}

/// Whether the template's own `Metadata: cfn-lint: config` leaves a rule on (`ignore_checks`, `include_checks`), as
/// cfn-lint's `set_template_args` and `_rule_is_enabled` decide when no command-line option overrides them.
pub fn enabled(template: &Node, rule: &str) -> bool {
    let config = template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config"));
    let list = |name: &str| -> Vec<&str> { config.and_then(|c| c.get(name)).filter(|l| l.is_seq()).map(|l| l.items().iter().filter_map(Node::as_str).collect()).unwrap_or_default() };
    let included = ["W", "E"].iter().copied().chain(list("include_checks")).any(|p| rule.starts_with(p));
    included && !list("ignore_checks").iter().any(|p| !p.is_empty() && rule.starts_with(p))
}

/// E1001, and through it every rule in [`KEYWORD_RULES`].
pub fn run(template: &Node, out: &mut Vec<Finding>) {
    let (schema, _) = schemas();
    crate::rules_resources::prepare(template);
    crate::rules_keyword::prepare(template);
    crate::fn_schema::prepare(template);
    crate::rules_bulk::prepare(template);
    let errs = Validator::new(schema, &Registry).iter_errors(Inst::of(template), schema, &Ctx::template());
    let mut found = Vec::new();
    for e in &errs {
        convert(e, &[], template, &None, &mut found);
    }
    // cfn-lint drops duplicate matches (same rule, message, position and parent)
    let mut seen = std::collections::HashSet::new();
    // E1001 `sections` (configure_rules): that top-level section is allowed (`properties/<name>: true`)
    let allowed = crate::providers::rule_values("E1001", "sections").last().map(|s| format!("Additional properties are not allowed ({} was unexpected)", crate::load::py_repr(s)));
    for f in found {
        if f.rule == "E1001" && allowed.as_deref() == Some(f.message.as_str()) {
            continue;
        }
        let key = (f.rule, f.message.clone(), (f.start.line, f.start.col), (f.end.line, f.end.col), f.parent.clone());
        if seen.insert(key) {
            out.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (files in snip6).
    use super::*;
    use crate::load::load;

    pub fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        run(&t, &mut out);
        let mut v: Vec<String> = out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect();
        v.sort();
        v
    }

    #[test]
    fn missing_resources_and_nulls_dropped_by_scenarios() {
        // cfn-lint 1.61.0 also hands the null to E3001 (its E0002 crash in E1029 is not copied)
        assert_eq!(lint("Resources:\n"), ["1:1:1:10:E3001:None is not of type 'object'", "1:1:2:1:E1001:'Resources' is a required property"]);
        assert_eq!(
            lint("Resources:\n  A:\n"),
            [
                "1:1:1:10:E1001:expected minimum property count: 1, found: 0",
                "2:3:2:4:E3001:Exception \"'NoneType' object has no attribute 'get'\" raised while validating 'cfnLint'",
                "2:3:2:4:E3001:None is not of type 'object'"
            ]
        );
    }

    #[test]
    fn unknown_top_level_keys() {
        let y = "AWSTemplateFormatVersion: 2010-09-09\nResources:\n  A: {Type: AWS::SNS::Topic}\nParameter: {}\nErrors: 1\n";
        assert_eq!(
            lint(y),
            [
                "4:1:4:10:E1001:Additional properties are not allowed ('Parameter' was unexpected. Did you mean 'Parameters'?)",
                "5:1:5:7:E1001:Additional properties are not allowed ('Errors' was unexpected)"
            ]
        );
    }

    /// Templates written to break this port (nulls, dates, odd keys, short-form keys, transforms, config), with the
    /// lines cfn-lint 1.61.0 prints for these rules in `tests/templates/expected.txt`.
    #[test]
    fn adversarial_templates_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/templates");
        let expected = std::fs::read_to_string(dir.join("expected.txt")).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n != "expected.txt").collect();
        names.sort();
        let mut failures = Vec::new();
        for name in &names {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            let t = load(&text).ok().flatten().unwrap();
            let mut got: Vec<String> = crate::rules::run(&t)
                .iter()
                .filter(|f| IMPLEMENTED.contains(&f.rule))
                .map(|f| format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
                .collect();
            got.sort();
            got.dedup();
            let mut want: Vec<String> = expected.lines().filter(|l| l.starts_with(&format!("{name}:"))).map(str::to_string).collect();
            want.sort();
            if got != want {
                failures.push(format!("{name}\n  got  {got:#?}\n  want {want:#?}"));
            }
        }
        assert!(names.len() >= 15 && failures.is_empty(), "{}", failures.join("\n"));
    }
}
