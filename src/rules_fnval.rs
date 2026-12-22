//! Rules about the VALUE of intrinsic functions (cfn-lint's `rules/functions/*Resolved.py`, `SubUnneeded.py`,
//! `conditions/EqualsIsUseful.py`).
//!
//! - W1020 (`SubUnneeded`): a well-formed `Fn::Sub` whose string has no `${...}`. cfn-lint runs it as a child rule of
//!   `Sub.fn_sub`, only when `BaseFn.validate` (schema of the function, then `resolve`, W1031) yields nothing; for a
//!   string without variables the resolved value is the string itself, so that check is the string against the schema
//!   the `Fn::Sub` stands in for.
//! - W8003 (`EqualsIsUseful`): a `Fn::Equals` of `Conditions` (sorted as `Condition.create_from_instance` sorts it) or of
//!   `Rules` that is always true or always false, reported only when the items themselves have no error; items that
//!   could carry one (functions other than a `Ref` to a string parameter, pseudo parameters as plain strings, dynamic
//!   references) are left silent.
//!
//! Left silent rather than guessed: the resolution errors themselves (W1030-W1036: `validator.resolve_value` of
//! parameters, mappings, `Fn::Sub` with variables...), W1001/W1028 (condition scenarios).
use crate::load::{Kind, Node, Pos, py_repr};
use crate::rules::Finding;
use crate::schema::{Ctx, Inst, Json, Py, Seg, VError, Validator, is_function, py};
use std::collections::HashSet;

/// Ported, off by default until 0 extra on every corpus (see `rules::unproven`).
pub const UNPROVEN: [&str; 0] = [];
/// 0 extra on the fixtures, the public templates, the mutants and the run with every rule on (cfn-lint 1.61.0).
pub const PROVEN: [&str; 23] = ["W1040", "W1019", "E1050", "W2030", "W6001", "E1027", "W1100", "W1101", "W1051", "W1031", "W1020", "W8003", "W1030", "W1032", "W1033", "W1034", "W1035", "W1036", "I1022", "W1053", "W1054", "W1001", "W1028"];

pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

thread_local! {
    static SAM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `SubUnneeded` stays quiet when `transform_pre` names the SAM transform (set by `fn_schema::prepare`).
pub fn set_sam(sam: bool) {
    SAM.with(|s| s.set(sam));
    MOVED.with(|m| m.borrow_mut().clear());
}

/// The id as a `'static` string when a schema error of this file is reported (`rules_schema::convert`).
pub fn static_id(rule: &str) -> Option<&'static str> {
    PROVEN.iter().chain(&UNPROVEN).find(|r| **r == rule && reported(r)).copied()
}

/// The rules of this file (for `Metadata: cfn-lint: config: ignore_checks` of a resource).
pub fn owns(rule: &str) -> bool {
    PROVEN.contains(&rule) || UNPROVEN.contains(&rule)
}

/// `_BaseFn._CONSTRAINING_SCHEMA_KEYS` and `_has_schema_constraints`: whether `resolve` runs at all.
fn constrains(s: &Json) -> bool {
    const KEYS: [&str; 17] = [
        "$ref", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
        "multipleOf", "format", "allOf", "anyOf", "oneOf", "not", "if",
    ];
    let Json::Obj(_) = s else { return false };
    if s.entries().iter().any(|(k, _)| KEYS.contains(&k.as_str())) {
        return true;
    }
    for key in ["items", "properties", "patternProperties", "additionalProperties"] {
        match s.get(key) {
            Some(v @ Json::Obj(_)) if key == "properties" || key == "patternProperties" => {
                if v.entries().iter().any(|(_, x)| constrains(x)) {
                    return true;
                }
            }
            Some(v @ Json::Obj(_)) if constrains(v) => return true,
            _ => {}
        }
    }
    false
}

/// `REGEX_SUB_PARAMETERS.findall` is not empty: `\${[^!].*?}` (`.` stops at a line break, `[^!]` does not).
fn has_variable(s: &str) -> bool {
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        let after = &rest[i + 2..];
        if let Some(c) = after.chars().next()
            && c != '!'
            && after[c.len_utf8()..].split('\n').next().is_some_and(|line| line.contains('}'))
        {
            return true;
        }
        rest = after;
    }
    false
}

/// W1020 for the `fn_sub` keyword: `base` is what `BaseFn.validate` gave (schema of the function and E1019's checks);
/// `s` the schema the `Fn::Sub` stands in for.
pub fn fn_sub<'t>(v: &Validator, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>, base: Vec<VError<'t>>) -> Vec<VError<'t>> {
    // W1031 (`SubResolved`): `BaseFn.resolve`, part of `BaseFn.validate`; what it reports stops the child rules
    if let (true, Some(entry)) = (base.is_empty(), inst.node.entries().first()) {
        let r = resolved(v, s, "fn_sub", inst, ctx, Vec::new(), entry);
        if !r.is_empty() {
            return r;
        }
    }
    if !base.is_empty() || !(reported("W1020") || reported("W1019")) || !crate::fn_schema::targets_known() {
        return base;
    }
    // inside another function (`Fn::Join`, `Fn::Base64`, `Ref`...) W1020 keeps its id: `fix_errors` only renames the
    // validator, and the keyword runs only where `Fn::Sub` is allowed (not in an `Fn::Select` list; cfn-lint 1.61.0)
    let Some(entry) = inst.node.entries().first() else { return base };
    if entry.1.start == Pos::default() || inst.node.start == Pos::default() {
        return base;
    }
    let (string, map) = match &entry.1.kind {
        Kind::Seq(items) if items.len() == 2 => (&items[0], Some(&items[1])),
        Kind::Seq(_) => return base,
        _ => (&entry.1, None),
    };
    let Some(Py::Str(text)) = Some(py(string)) else { return base };
    // the variable map: a function there is checked by E1019 first; left silent
    if map.is_some_and(|m| !m.is_map() || is_function(&Inst::of(m)).is_some()) {
        return base;
    }
    // the two-item form's findings name no node of the mapping (`[1, key, 'Fn::Sub']`, `[0, 'Fn::Sub']`): they sit
    // on the key above it; under a list item (`Fn::Join`, `Fn::FindInMap`...) on the last key of the path (pc-209
    // lo/012754: `"Fn::FindInMap"`), given as `path_override` (read once the error's own path is not empty)
    let above: Option<Box<[Seg<'t>]>> = match ctx.path.iter().rposition(|p| matches!(p, Seg::Key(_))) {
        Some(j) if map.is_some() && j + 1 < ctx.path.len() => Some(ctx.path[..=j].to_vec().into_boxed_slice()),
        _ => None,
    };
    if map.is_some() && !matches!(ctx.path.last(), Some(Seg::Key(_))) && above.is_none() {
        return base;
    }
    // `tail`: the path steps json shows below the `Fn::Sub` (`[1, key, 'Fn::Sub']`, `[0, 'Fn::Sub']`)
    let place = |e: &mut VError<'t>, tail: Vec<crate::rules::PathSeg>| {
        if let Some(a) = &above {
            e.path.push_back(Seg::Index(1));
            e.path_override = Some(a.clone());
            e.json_below_override = ctx.path[a.len()..].iter().map(crate::rules_schema::path_seg).chain(tail).collect();
        } else {
            e.json_tail = tail;
        }
    };
    let mut out = Vec::new();
    // W1019 (`SubParametersUsed`, cfn-lint 1.63 hands it the whole value): each key of the map that no `${...}` of the
    // string names; its path `[1, key, 'Fn::Sub']` names no node of the mapping, so it sits on the key above
    if let Some(m) = map
        && reported("W1019")
        && w1031_quiet(v, s, inst, ctx, entry) == Some(true)
    {
        let used = sub_variables(&text);
        let mut seen: Vec<String> = Vec::new();
        for (k, _) in m.entries() {
            let shown = py(k).repr();
            if seen.contains(&shown) {
                continue;
            }
            seen.push(shown.clone());
            if !matches!(py(k), Py::Str(ref x) if used.iter().any(|u| u == x.as_ref())) {
                let mut e = VError::new(format!("Parameter {shown} not used in 'Fn::Sub'"));
                e.keyword = Some("fn_sub".into());
                e.rule = Some("W1019");
                place(&mut e, vec![1usize.into(), crate::rules::seg_key(k), "Fn::Sub".into()]);
                out.push(e);
            }
        }
    }
    if !reported("W1020") || SAM.with(std::cell::Cell::get) || has_variable(&text) {
        return out;
    }
    if constrains(s) {
        let node = Node { kind: Kind::Scalar { value: text.to_string(), plain: false }, start: entry.1.start, end: entry.1.end };
        let c = Ctx { strict_types: false, ..ctx.clone() };
        // `resolve` reports W1031 (not ported) and the child rules do not run. With variables in the map, whether it
        // resolves at all depends on them: left silent too
        // W3002's note on a templated path is not reported for a resolved value (`TemplateURL: {"Fn::Sub": "x"}`,
        // pc-205 lo/004273: cfn-lint prints W1020 alone)
        let errs = v.descend(Inst::of(&node), s, &c, None, None, None);
        if errs.iter().any(|e| !e.message.starts_with("This code may only work with 'package'")) {
            return out;
        }
    }
    let mut e = VError::new("'Fn::Sub' isn't needed because there are no variables");
    // cfn-lint 1.63 hands the whole `Fn::Sub` value to W1020: the two-item form's path `[0, 'Fn::Sub']` names no
    // node of the mapping, so the finding sits on the key above it
    if map.is_none() {
        e.path.push_back(Seg::Key(entry));
    }
    e.keyword = Some("fn_sub".into());
    e.rule = Some("W1020");
    place(&mut e, if map.is_some() { vec![0usize.into(), "Fn::Sub".into()] } else { Vec::new() });
    out.push(e);
    out
}

/// Whether `BaseFn.resolve` (W1031) reports nothing for this `Fn::Sub`, so that its child rules run: `None` where
/// that is not known (the same limits as [`resolved`]).
fn w1031_quiet<'t>(v: &Validator, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>, entry: &'t (Node, Node)) -> Option<bool> {
    if !constrains(s) {
        return Some(true);
    }
    if ctx.path.iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref" || k == "Condition"))) {
        return None;
    }
    if ctx.path.len() > 1 && let Seg::Key((_, item)) = &ctx.path[1] && item.get("Condition").is_some() {
        return None;
    }
    let values = crate::resolve::value(inst.node)?;
    let c = Ctx { strict_types: false, ..ctx.clone() };
    let mut quiet = true;
    for value in &values {
        let from = if value.at.is_some() { crate::schema::SWAP_PARAMETER_VALUE } else { 0 };
        let errs = v.descend(Inst::of(&value.node), s, &Ctx { swaps: c.swaps | from, ..c.clone() }, Some(Seg::Key(entry)), None, None);
        if errs.iter().any(|e| e.unknown || e.message.starts_with("This code may only work with 'package'")) || value.from_parameters {
            return None;
        }
        if errs.is_empty() {
            return Some(true);
        }
        quiet = false;
    }
    Some(quiet)
}

/// Python's `\s` on a `str`.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `re.findall(REGEX_SUB_PARAMETERS, s)` with `REGEX_SUB_PARAMETERS = r"\${\s*([^!\s].*?)\s*}"`.
fn sub_variables(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = s[at..].find("${").map(|i| at + i) {
        let mut k = i + 2;
        while let Some(c) = s[k..].chars().next().filter(|c| py_space(*c)) {
            k += c.len_utf8();
        }
        let found = s[k..].chars().next().filter(|c| *c != '!' && !py_space(*c)).and_then(|c| {
            let mut m = k + c.len_utf8();
            loop {
                let mut w = m;
                while let Some(x) = s[w..].chars().next().filter(|x| py_space(*x)) {
                    w += x.len_utf8();
                }
                if s[w..].starts_with('}') {
                    return Some((m, w + 1));
                }
                let next = s[m..].chars().next().filter(|x| *x != '\n')?;
                m += next.len_utf8();
            }
        });
        match found {
            Some((m, end)) => {
                out.push(s[k..m].to_string());
                at = end;
            }
            None => at = i + 1,
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// W1030
// ---------------------------------------------------------------------------------------------------------------------

/// W1030 (`RefResolved`) for the `ref` keyword: `BaseFn.resolve` of `Ref.ref`, run when `BaseFn.validate` found
/// nothing (`base` = what the `Ref` checks gave; the later "is not of type" check of `Ref.ref` is not part of it).
/// `s` is the schema the `Ref` stands in for. Each value `ref_value` yields (src/resolve.rs) is checked against `s`
/// (non-strict types); a value from a parameter reports its errors even when another value passes, a pseudo
/// parameter only when none passes. Each error sits on the `Ref` key, `repr(value)` swapped for `repr(instance)`.
pub fn fn_ref<'t>(v: &Validator, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>, mut base: Vec<VError<'t>>) -> Vec<VError<'t>> {
    if !reported("W1030") || !crate::fn_schema::targets_known() || !constrains(s) {
        return base;
    }
    let me = inst.py().repr();
    if base.iter().any(|e| !(e.message.starts_with(&me) && e.message[me.len()..].starts_with(" is not of type "))) {
        return base;
    }
    let Some(entry) = inst.node.entries().first() else { return base };
    let Some(name) = entry.1.as_str() else { return base };
    if entry.1.start == Pos::default() || inst.node.start == Pos::default() {
        return base;
    }
    // inside another function its `fix_errors` renames what comes out here; inside `Fn::If` the conditions may drop
    // values and the error lands on the property: left silent. The index of an `Fn::Select` (only `fix_errors` renames the
    // keyword there, the rule stays W1030) is the one place ported (pc-207 lo/000773)
    let select_index = ctx.path.len() >= 2
        && matches!(ctx.path[ctx.path.len() - 2], Seg::Key((k, _)) if k.as_str() == Some("Fn::Select"))
        && matches!(ctx.path[ctx.path.len() - 1], Seg::Index(0))
        && !ctx.path[..ctx.path.len() - 2].iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref")));
    // the `Ref` is itself a branch of an `Fn::If`, or an item of a list that is one: reported when the condition
    // compares only `AWS::Region` and the branch can hold in `us-east-1` (pc-3030 lo/004147), or compares neither
    // `AWS::Region` nor this name: `Conditions.satisfiable` finds no parameter and keeps the value without solving,
    // even for a branch W1028 calls unreachable (rut 13/14-W1030, tests/cases_76/W1030-if-branch)
    let n = ctx.path.len();
    let fn_key = |p: &Seg| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref"));
    let branch = |j: usize| match (ctx.path.get(j), ctx.path.get(j + 1)) {
        (Some(Seg::Key((k, item))), Some(Seg::Index(i @ (1 | 2)))) if k.as_str() == Some("Fn::If") && !ctx.path[..j].iter().any(fn_key) => {
            item.items().first().and_then(|c| c.as_str()).map(|c| (c, *i == 1))
        }
        _ => None,
    };
    let at = if n >= 2 { branch(n - 2) } else { None }
        .or_else(|| if n >= 3 && matches!(ctx.path[n - 1], Seg::Index(_)) { branch(n - 3) } else { None });
    let if_branch = at.is_some_and(|(c, b)| {
        crate::rules_resources::region_pin(c, b) == Some(true)
            || crate::rules_resources::condition_refs(c).is_some_and(|refs| !refs.iter().any(|r| r == name || r == "AWS::Region"))
    });
    if !select_index && !if_branch && ctx.path.iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref"))) {
        return base;
    }
    // `Conditions.satisfiable(status, ref_values)` with the `Condition` pinned: values pass when its Equals compare
    // neither this parameter nor `AWS::Region` (the other `ref_values` entry)
    if ctx.path.len() > 1 && resource_condition(ctx) {
        let c = match &ctx.path[1] { Seg::Key((_, item)) => item.get("Condition").and_then(|c| c.as_str()), Seg::Index(_) => None };
        // only `AWS::Region` compared: the solver answers (pc-3030 lo/004147)
        if !c.and_then(crate::rules_resources::condition_refs).is_some_and(|refs| !refs.iter().any(|r| r == name || r == "AWS::Region"))
            && c.and_then(|c| crate::rules_resources::region_pin(c, true)) != Some(true)
        {
            return base;
        }
    }
    // an `Fn::If` that `properties` resolved on the way (its key is not in the path) pins its condition the same way
    // (pc-213 lo/016344: an `UpdatePolicy` whose false branch is `Ref AWS::Region`, `IsProd` comparing the region)
    if if_pins(ctx, inst.node.start).any(|(c, b)| {
        !c.and_then(crate::rules_resources::condition_refs).is_some_and(|refs| !refs.iter().any(|r| r == name || r == "AWS::Region"))
            && c.zip(b).and_then(|(c, b)| crate::rules_resources::region_pin(c, b)) != Some(true)
    }) {
        return base;
    }
    // `resolve_value` raising: the exception ends the `ref` keyword, the later checks of `Ref.ref` never run
    if let Some(m) = crate::resolve::ref_raise(name) {
        let mut e = VError::new(format!("Exception {} raised while validating 'ref'", py_repr(&m)));
        e.keyword = Some("ref".into());
        e.rule = Some("E1020");
        return vec![e];
    }
    let Some(r) = crate::resolve::ref_value(name) else { return base };
    let from = if r.from_parameters { crate::schema::SWAP_PARAMETER_VALUE } else { 0 };
    let c = Ctx { strict_types: false, swaps: ctx.swaps | from, ..ctx.clone() };
    let scalar = |x: &String| Node { kind: Kind::Scalar { value: x.clone(), plain: false }, start: entry.1.start, end: entry.1.end };
    let mut out: Vec<VError<'t>> = Vec::new();
    let mut moved: Vec<Finding> = Vec::new();
    // E3031/E3030/E3034 pass a value resolved from `Parameters` to W2031/W2030/W2034 (resource properties only)
    let in_properties = matches!(ctx.path.first(), Some(Seg::Key((k, _))) if k.as_str() == Some("Resources"))
        && matches!(ctx.path.get(2), Some(Seg::Key((k, _))) if k.as_str() == Some("Properties"));
    let usage: Vec<String> = ctx.path.iter().map(|p| match p {
        Seg::Key((k, _)) => k.as_str().map_or_else(|| py(k).repr(), str::to_string),
        Seg::Index(i) => i.to_string(),
    }).collect();
    for (i, value) in r.values.iter().enumerate() {
        let (node, repr) = match value {
            crate::resolve::Val::Str(x) => (scalar(x), py_repr(x)),
            crate::resolve::Val::List(xs) => (
                Node { kind: Kind::Seq(xs.iter().map(scalar).collect()), start: entry.1.start, end: entry.1.end },
                format!("[{}]", xs.iter().map(|x| py_repr(x)).collect::<Vec<_>>().join(", ")),
            ),
        };
        // `AvailabilityZone.validate` skips a zone whose path holds a function (the `Ref` here): never resolved
        // (pc-3034 lo/008939: an AZ parameter with `MaxValue`)
        let errs: Vec<VError> = v.descend(Inst::of(&node), s, &c, None, None, None).into_iter().filter(|e| !e.message.starts_with("Avoid hardcoding availability zones")).collect();
        // `pattern`, `enum` and the ranges hand a resolved value to W2031/W2030/W2034 (`rules/parameters/*.py`), which
        // set `path_override` to where the value comes from: the error moves to the parameter (`Default` key,
        // `AllowedValues` item) and the message adds "at '<usage>'"; elsewhere left silent
        let overridden = |e: &VError| e.keyword.as_deref().is_some_and(|k| crate::schema::PARAMETER_KEYWORDS.contains(&k));
        let at = r.at.get(i).copied().filter(|a| a.0 != Pos::default() && r.from_parameters && in_properties);
        // W3002's templated-path note (a resolved `AWS::Region` there is not reported by cfn-lint: mut2/lo/007793.json)
        // (a pseudo parameter has no `value_path`: its errors stay W1030 on the `Ref`)
        if errs.iter().any(|e| e.unknown || (overridden(e) && at.is_none() && r.from_parameters) || e.message.starts_with("This code may only work with 'package'")) {
            return base;
        }
        if errs.is_empty() && !r.from_parameters {
            return base;
        }
        for e in errs {
            if let Some((start, end)) = at.filter(|_| overridden(&e)) {
                let message = format!("{} when 'Ref' is resolved at {}", e.message.replace(&repr, &me), py_repr(&usage.join("/")));
                if !moved.iter().any(|f| f.message == message && f.start == start) {
                    let text = match value { crate::resolve::Val::Str(x) => Some(x.as_str()), crate::resolve::Val::List(_) => None };
                    moved.push(Finding { path: crate::resolve::value_path((start, end), text), parent: None, rule: "W1030", message, start, end });
                }
                continue;
            }
            let message = format!("{} when 'Ref' is resolved", e.message.replace(&repr, &me));
            if out.iter().any(|o| o.message == message) {
                continue;
            }
            let mut n = VError::new(message);
            n.path.push_back(Seg::Key(entry));
            n.keyword = Some("ref".into());
            n.rule = Some("W1030");
            n.context = resolved_context(&e, "ref", "W1030", "Ref", &repr, &me, r.from_parameters);
            out.push(n);
        }
    }
    MOVED.with(|m| m.borrow_mut().extend(moved.drain(..).map(|f| (f, entry.0.start))));
    out.append(&mut base);
    out
}

/// W1031-W1036 (`*Resolved`): `BaseFn.resolve` of the other functions with a `resolved_rule`, run when
/// `BaseFn.validate` found nothing (`base`); `k` is the keyword (`fn_select`...). The values come from
/// `resolve::value` (one region only); errors sit on the function key, `repr(value)` swapped for `repr(instance)`.
/// Plus I1022 (`SubNotJoin`), the child rule `Join.fn_join` runs whatever `BaseFn.validate` gave, at any depth (inside
/// other functions, `Tags`, `AWS::CloudFormation::Init`), always under its own id ([`i1022_ids`]).
pub fn fn_value<'t>(v: &Validator, s: &Json, k: &str, inst: Inst<'t>, ctx: &Ctx<'t>, base: Vec<VError<'t>>) -> Vec<VError<'t>> {
    let Some(entry) = inst.node.entries().first() else { return base };
    let mut out = resolved(v, s, k, inst, ctx, base, entry);
    // W6001, `ImportValue`'s child rule: an import anywhere under an output's `Value`
    if k == "fn_importvalue" && reported("W6001") && ctx.path.len() >= 3 && ctx.path[0].is("Outputs") && ctx.path[2].is("Value") {
        let mut e = VError::new(format!("The output value {} is an import from another output", inst.py().repr()));
        e.path.push_back(Seg::Key(entry));
        e.keyword = Some("fn_importvalue".into());
        e.rule = Some("W6001");
        out.push(e);
    }
    if k == "fn_join" && reported("I1022") && !crate::resolve::is_cdk() && sub_not_join(&entry.1) {
        let mut e = VError::new(I1022_MESSAGE);
        e.path.push_back(Seg::Key(entry));
        e.path.push_back(Seg::Index(0));
        e.keyword = Some("fn_join".into());
        e.rule = Some("I1022");
        out.push(e);
        // a resource's `Metadata` (E3028, `CfnInit` E3009) and `Conditions` hand their errors on with the id they carry,
        // but this engine keeps only the function rules' ids there: the match goes straight to [`run`]
        // (templates/public/watchmaker.json:648, tests/i1022/nested.yaml:8 and :18)
        let metadata = ctx.path.len() > 2 && ctx.path[0].is("Resources") && ctx.path[2].is("Metadata");
        if metadata || ctx.path.first().is_some_and(|p| p.is("Conditions")) {
            let tail = [Seg::Key(entry), Seg::Index(0)];
            let path = ctx.path.iter().chain(&tail).map(|s| crate::rules::seg_of(&match s {
                Seg::Key((k, _)) => py(k),
                Seg::Index(i) => Py::Int(*i as i128),
            }));
            let first = &entry.1.items()[0];
            let f = Finding { path: Some(path.collect()), parent: None, rule: "I1022", message: I1022_MESSAGE.into(), start: first.start, end: first.end };
            let at = f.start;
            MOVED.with(|m| m.borrow_mut().push((f, at)));
        }
    }
    out
}

const I1022_MESSAGE: &str = "Prefer using Fn::Sub over Fn::Join with an empty delimiter";

/// A resource's own `Metadata: cfn-lint: config: ignore_checks: [I1022]` (`fn_schema::suppressed`), for the matches
/// that did not go through that check under their own id.
fn i1022_ignored(t: &Node, f: &Finding) -> bool {
    let Some([crate::rules::PathSeg::Key(r), crate::rules::PathSeg::Key(name), ..]) = f.path.as_deref() else { return false };
    let Some(res) = t.entries().iter().find(|(k, _)| r == "Resources" && k.as_str() == Some("Resources")) else { return false };
    res.1.entries().iter().find(|(k, _)| k.as_str() == Some(name.as_str())).is_some_and(|e| crate::fn_schema::suppressed(t, "I1022", &[Seg::Key(res), Seg::Key(e)]))
}

/// I1022 keeps its id wherever it is raised (`rule=self`); the ids this engine puts on function errors ahead of time
/// (`Fn::Base64` E1021, `Fn::FindInMap` E1011, an outer `Fn::Join` E1022) and the `Tags` reset (E3024) are not its
/// parents' to replace. The message is SubNotJoin's alone.
fn i1022_ids(t: &Node, out: &mut Vec<Finding>) {
    let mut seen: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    out.retain_mut(|f| {
        if f.message != I1022_MESSAGE {
            return true;
        }
        if f.rule != "I1022" && i1022_ignored(t, f) {
            return false;
        }
        f.rule = "I1022";
        f.parent = None;
        seen.insert((f.start.line, f.start.col, f.end.line, f.end.col))
    });
}

fn resolved<'t>(v: &Validator, s: &Json, k: &str, inst: Inst<'t>, ctx: &Ctx<'t>, base: Vec<VError<'t>>, entry: &'t (Node, Node)) -> Vec<VError<'t>> {
    let (rule, name) = match k {
        "fn_findinmap" => ("W1034", "Fn::FindInMap"),
        "fn_join" => ("W1032", "Fn::Join"),
        "fn_split" => ("W1033", "Fn::Split"),
        "fn_select" => ("W1035", "Fn::Select"),
        "fn_getazs" => ("W1036", "Fn::GetAZs"),
        "fn_sub" => ("W1031", "Fn::Sub"),
        "fn_tojsonstring" => ("W1040", "Fn::ToJsonString"),
        _ => return base,
    };
    if !base.is_empty() || !reported(rule) || !crate::fn_schema::targets_known() || !constrains(s) {
        return base;
    }
    if entry.0.start == Pos::default() || inst.node.start == Pos::default() {
        return base;
    }
    // inside another function its `fix_errors` renames what comes out here; `Fn::If` and a resource `Condition`
    // make `satisfiable` drop values: left silent
    if ctx.path.iter().any(|p| matches!(p, Seg::Key((k, _)) if k.as_str().is_some_and(|k| k.starts_with("Fn::") || k == "Ref" || k == "Condition"))) {
        return base;
    }
    if ctx.path.len() > 1 && let Seg::Key((_, item)) = &ctx.path[1] && let Some(c) = item.get("Condition") {
        // `satisfiable` keeps every value unless a `Ref` inside is read by a condition (or the name is unknown)
        let c = c.as_str();
        let mut names = crate::resolve::refs(inst.node);
        // the variables of `Fn::Sub` are not `Ref` nodes `refs` finds
        if k == "fn_sub" {
            let string = if entry.1.is_seq() { entry.1.items().first() } else { Some(&entry.1) };
            let Some(vars) = string.and_then(Node::as_str).and_then(crate::resolve::sub_parameters) else { return base };
            names.extend(vars);
        }
        // a condition on `AWS::Region` that cannot hold in the region checked drops every value
        let region_off = c.is_some_and(|c| {
            crate::rules_resources::condition_refs(c).is_none_or(|refs| refs.iter().any(|r| r == "AWS::Region")) && crate::rules_resources::region_pin(c, true) != Some(true)
        });
        if region_off || c.is_none() || crate::resolve::conditional("", c) || names.iter().any(|n| crate::resolve::conditional(n, c)) {
            return base;
        }
    }
    let Some(values) = crate::resolve::value(inst.node) else { return base };
    let in_properties = matches!(ctx.path.first(), Some(Seg::Key((k, _))) if k.as_str() == Some("Resources"))
        && matches!(ctx.path.get(2), Some(Seg::Key((k, _))) if k.as_str() == Some("Properties"));
    let usage: Vec<String> = ctx.path.iter().map(|p| match p {
        Seg::Key((k, _)) => k.as_str().map_or_else(|| py(k).repr(), str::to_string),
        Seg::Index(i) => i.to_string(),
    }).collect();
    let mut moved: Vec<Finding> = Vec::new();
    let me = inst.py().repr();
    let c = Ctx { strict_types: false, ..ctx.clone() };
    let mut out: Vec<VError<'t>> = Vec::new();
    for value in &values {
        // `descend(path=key)`: the function key is in the context path (W3010 and others stay quiet under it)
        let from = if value.at.is_some() { crate::schema::SWAP_PARAMETER_VALUE } else { 0 };
        let errs = v.descend(Inst::of(&value.node), s, &Ctx { swaps: c.swaps | from, ..c.clone() }, Some(Seg::Key(entry)), None, None);
        let overridden = |e: &VError| value.from_parameters && e.keyword.as_deref().is_some_and(|k| crate::schema::PARAMETER_KEYWORDS.contains(&k));
        // W2031/W2030/W2034 move an error of a value from `Parameters` to the parameter key (`path_override`)
        let at = value.at.filter(|_| in_properties);
        if errs.iter().any(|e| e.unknown || (overridden(e) && at.is_none()) || e.message.starts_with("This code may only work with 'package'")) {
            return base;
        }
        if errs.is_empty() && !value.from_parameters {
            return base;
        }
        let repr = py(&value.node).repr();
        for e in errs {
            if let Some((start, end)) = at.filter(|_| overridden(&e)) {
                let message = format!("{} when '{name}' is resolved at {}", e.message.replace(&repr, &me), py_repr(&usage.join("/")));
                if !moved.iter().any(|f| f.message == message && f.start == start) {
                    moved.push(Finding { path: crate::resolve::value_path((start, end), crate::resolve::py_text(&value.node).as_deref()), parent: None, rule, message, start, end });
                }
                continue;
            }
            let message = format!("{} when '{name}' is resolved", e.message.replace(&repr, &me));
            if out.iter().any(|o| o.message == message) {
                continue;
            }
            let mut n = VError::new(message);
            n.path.push_back(Seg::Key(entry));
            n.keyword = Some(k.to_string());
            n.rule = Some(rule);
            n.context = resolved_context(&e, k, rule, name, &repr, &me, from != 0);
            out.push(n);
        }
    }
    MOVED.with(|m| m.borrow_mut().extend(moved.drain(..).map(|f| (f, entry.0.start))));
    out
}

/// `BaseFn._clean_resolve_errors` on the errors under one (each branch of an `anyOf`): same rule, same ending. A child
/// that `enum`, `pattern` or a range hands to the parameter (`path_override`) is left silent.
fn resolved_context<'t>(e: &VError<'_>, k: &str, rule: &'static str, name: &str, repr: &str, me: &str, from_parameters: bool) -> Vec<VError<'t>> {
    let kept = e.context.iter().filter(|c| !(from_parameters && c.keyword.as_deref().is_some_and(|k| crate::schema::PARAMETER_KEYWORDS.contains(&k))));
    kept.map(|c| {
        let mut x = VError::new(format!("{} when '{name}' is resolved", c.message.replace(repr, me)));
        x.keyword = Some(k.to_string());
        x.rule = Some(rule);
        x.context = resolved_context(c, k, rule, name, repr, me, from_parameters);
        x
    }).collect()
}

/// `SubNotJoin.validate` on the value of `Fn::Join`; `false` also where cfn-lint would raise.
fn sub_not_join(value: &Node) -> bool {
    let items = value.items();
    if !value.is_seq() || items.len() < 2 || !matches!(py(&items[0]), Py::Str(s) if s.is_empty()) || !items[1].is_seq() {
        return false;
    }
    items[1].items().iter().all(|e| {
        if !e.is_map() || e.entries().len() != 1 {
            return true;
        }
        let (key, v) = &e.entries()[0];
        match key.as_str() {
            Some("Fn::Sub") => matches!(py(v), Py::Str(_)),
            Some("Ref" | "Fn::GetAtt") => true,
            _ => false,
        }
    })
}

/// W1053 (`dynamicReferenceSpaces`) and W1054 (`rawPseudoParameter`), the keywords `FunctionFilter.filter` adds.
pub fn raw_string<'t>(k: &str, inst: Inst<'t>) -> Vec<VError<'t>> {
    let (rule, message) = match (k, inst.py()) {
        ("dynamicReferenceSpaces", p) => ("W1053", format!("{} has spaces and will not be resolved as a dynamic reference. Remove spaces from '{{{{resolve:...}}}}'", p.repr())),
        ("rawPseudoParameter", p @ Py::Str(_)) => ("W1054", format!("{} is a pseudo-parameter and should probably be used as 'Ref: {}' instead of a plain string", p.repr(), p.str())),
        _ => return Vec::new(),
    };
    // only under a rule of a linted template (the bare keyword tests of tests/schema_cases.json have none)
    if !reported(rule) || !crate::fn_schema::targets_known() {
        return Vec::new();
    }
    let mut e = VError::new(message);
    e.keyword = Some(k.to_string());
    e.rule = Some(rule);
    vec![e]
}

thread_local! {
    /// W1030 errors placed on the parameter (`path_override`), handed to [`run`].
    /// Findings moved to another place (a parameter), with where they were made (the `Ref` being checked): cfn-lint
    /// prints them in walk order among the rule's other findings.
    static MOVED: std::cell::RefCell<Vec<(Finding, Pos)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A finding placed on a parameter key from elsewhere (W2030 of `GetAtt._resolve_getatt`, `fn_schema`); same ones once.
pub fn move_finding(f: Finding, origin: Pos) {
    MOVED.with(|m| {
        let mut m = m.borrow_mut();
        if !m.iter().any(|(o, _)| o.rule == f.rule && o.start == f.start && o.message == f.message) {
            m.push((f, origin));
        }
    });
}

/// The resource or output holding the `Ref` has a `Condition`.
/// The conditions of the `Fn::If` values the path went through without naming their key (`None`: not a name).
/// With the branch holding `at` (true, false; `None`: neither).
fn if_pins<'a>(ctx: &'a Ctx, at: Pos) -> impl Iterator<Item = (Option<&'a str>, Option<bool>)> {
    fn holds(n: &Node, at: Pos) -> bool {
        n.start == at || n.entries().iter().any(|(_, v)| holds(v, at)) || n.items().iter().any(|v| holds(v, at))
    }
    ctx.path.iter().filter_map(move |p| match p {
        Seg::Key((_, item)) if item.is_map() && item.entries().len() == 1 => item.get("Fn::If").map(|f| {
            let it = f.items();
            let branch = if it.get(1).is_some_and(|n| holds(n, at)) { Some(true) } else if it.get(2).is_some_and(|n| holds(n, at)) { Some(false) } else { None };
            (it.first().and_then(|c| c.as_str()), branch)
        }),
        _ => None,
    })
}

fn resource_condition(ctx: &Ctx) -> bool {
    matches!(&ctx.path[1], Seg::Key((_, item)) if item.get("Condition").is_some())
}

// ---------------------------------------------------------------------------------------------------------------------
// W8003
// ---------------------------------------------------------------------------------------------------------------------

/// `_equals.py`'s `_sorted`, as a comparison of two values (the same as `rules_fn::equals_cmp`).
fn equals_cmp(a: &Node, b: &Node) -> i32 {
    if a.is_map() && b.is_map() {
        return match (is_function(&Inst::of(a)), is_function(&Inst::of(b))) {
            (None, Some(_)) => 1,
            (Some(_), None) => -1,
            (None, None) => 0,
            (Some((ka, va)), Some((kb, vb))) => {
                if ka == "Ref" && kb == "Ref" && va.as_str().is_some() && vb.as_str().is_some() {
                    return if va.as_str() <= vb.as_str() { -1 } else { 1 };
                }
                if ka <= kb { -1 } else { 1 }
            }
        };
    }
    if py(a).str() <= py(b).str() { -1 } else { 1 }
}

/// The `Fn::Equals` lists `Condition.create_from_instance` swaps (`Err`: the ValueError that ends the walk).
fn collect_swaps(n: &Node, out: &mut HashSet<*const Node>) -> Result<(), ()> {
    let (name, value) = is_function(&Inst::of(n)).ok_or(())?;
    if !matches!(name, "Fn::And" | "Fn::Or" | "Fn::Not" | "Fn::Equals" | "Condition") {
        return Err(());
    }
    if name == "Condition" {
        return if value.as_str().is_some() { Ok(()) } else { Err(()) };
    }
    if !value.is_seq() {
        return Err(());
    }
    if name == "Fn::Equals" {
        let items = value.items();
        if items.len() != 2 {
            return Err(());
        }
        if equals_cmp(&items[1], &items[0]) < 0 {
            out.insert(value as *const Node);
        }
        return Ok(());
    }
    for item in value.items() {
        collect_swaps(item, out)?;
    }
    if name == "Fn::Not" && value.items().len() != 1 {
        return Err(());
    }
    Ok(())
}

const SAFE_PSEUDO: [&str; 6] = ["AWS::Region", "AWS::AccountId", "AWS::StackName", "AWS::StackId", "AWS::Partition", "AWS::URLSuffix"];
const PSEUDO: [&str; 9] = ["AWS::Region", "AWS::AccountId", "AWS::StackName", "AWS::StackId", "AWS::Partition", "AWS::URLSuffix", "AWS::NoValue", "AWS::NotificationARNs", "AWS::TransformId"];

/// An item of `Fn::Equals` that surely has no error of its own (scalars but null, a `Ref` to a string parameter).
fn clean_item(t: &Node, n: &Node) -> bool {
    match py(n) {
        Py::Str(s) => !PSEUDO.contains(&s.as_ref()) && equals_string_clean(&s),
        Py::Bool(_) | Py::Int(_) | Py::Float(_) => !n.is_map() && !n.is_seq(),
        _ if n.is_map() && n.entries().len() == 1 => {
            let Some(("Ref", target)) = is_function(&Inst::of(n)) else { return false };
            let Some(name) = target.as_str().filter(|_| matches!(py(target), Py::Str(_))) else { return false };
            if SAFE_PSEUDO.contains(&name) {
                return true;
            }
            let params = t.get("Parameters").filter(|p| p.is_map());
            let hits: Vec<&Node> = params.map(Node::entries).unwrap_or_default().iter().filter(|(k, _)| k.as_str() == Some(name) && matches!(py(k), Py::Str(_))).map(|(_, v)| v).collect();
            hits.len() == 1 && hits[0].get("Type").and_then(|x| x.as_str().filter(|_| matches!(py(x), Py::Str(_)))).is_some_and(|ty| ty == "String" || ty == "Number")
        }
        _ => false,
    }
}

/// A string item of a condition's `Fn::Equals` with no error of its own: a dynamic reference that passes E1050 and its
/// children there (ssm only: ssm-secure and secretsmanager are refused outside resource properties), no
/// `{{ resolve` with spaces (W1053). `${...}` is fine: E1029 is a rule of its own and does not stop W8003 (pc-208
/// lo/003565, w.yaml/w2.yaml of thua208).
fn equals_string_clean(s: &str) -> bool {
    let (dynamic, spaces) = crate::schema::dyn_ref();
    if dynamic.search(s) {
        let ctx = Ctx { path: Vec::new(), cfn_path: Vec::new(), functions: Vec::new(), strict_types: false, unresolvable: false, add_cfn_lint_keyword: false, validate_dynamic_references: true, swaps: 0 };
        return dynamic_reference(s, &ctx).is_empty();
    }
    !spaces.search(s)
}

fn truthy(n: &Node) -> bool {
    match py(n) {
        Py::Bool(b) => b,
        Py::Int(i) => i != 0,
        Py::Float(f) => f != 0.0,
        Py::Str(s) => !s.is_empty(),
        Py::None => false,
        _ => !n.entries().is_empty() || !n.items().is_empty(),
    }
}

/// `EqualsIsUseful.equals_is_useful` on two clean items, in cfn-lint's order.
fn useful_message(a: &Node, b: &Node) -> Option<String> {
    let repr = format!("[{}, {}]", py(a).repr(), py(b).repr());
    if py(a).repr() == py(b).repr() && a.is_map() == b.is_map() {
        return Some(format!("{repr} will always return True or False"));
    }
    let is_bool = |n: &Node| matches!(py(n), Py::Bool(_)) && !n.is_map();
    let mut first = py(a).str();
    if is_bool(a) {
        first = if truthy(a) { "true".into() } else { "false".into() };
    }
    if is_bool(b) {
        // cfn-lint's own slip: the second item's type decides, the first item (already "true"/"false" text when it is a
        // boolean, so truthy) gives the value
        first = if is_bool(a) || truthy(a) { "true".into() } else { "false".into() };
    }
    let second = py(b).str();
    if first == second {
        return Some(format!("{repr} will always return True"));
    }
    (!a.is_map() && !b.is_map()).then(|| format!("{repr} will always return False"))
}

struct W8003<'a> {
    template: &'a Node,
    swapped: HashSet<*const Node>,
    out: &'a mut Vec<Finding>,
}

impl W8003<'_> {
    /// A condition value; `at` is where an error on the value itself is reported.
    /// `path` is where cfn-lint's validator stands on `n` (json's `Path`).
    fn walk(&mut self, n: &Node, at: (Pos, Pos), depth: u8, rules: bool, path: &mut Vec<crate::rules::PathSeg>) {
        let Some((name, value)) = is_function(&Inst::of(n)) else { return };
        if n.entries().len() != 1 || depth > 64 {
            return;
        }
        match name {
            "Fn::Equals" if value.is_seq() && value.items().len() == 2 => {
                let items = value.items();
                let (a, b) = if self.swapped.contains(&(value as *const Node)) { (&items[1], &items[0]) } else { (&items[0], &items[1]) };
                if clean_item(self.template, a) && clean_item(self.template, b)
                    && let Some(message) = useful_message(a, b)
                    // `Rules` are not sorted: only the order-free message there
                    && (!rules || message.ends_with("True or False"))
                    // cfn-lint drops a match equal to one it has (conditions that Fn::ForEach copies share a place)
                    && !self.out.iter().any(|f| f.rule == "W8003" && f.start == at.0 && f.end == at.1 && f.message == message)
                {
                    self.out.push(Finding { path: Some(path.clone()), parent: None, rule: "W8003", message, start: at.0, end: at.1 });
                }
            }
            "Fn::And" | "Fn::Or" | "Fn::Not" if value.is_seq() => {
                for (i, item) in value.items().iter().enumerate() {
                    path.extend([name.into(), crate::rules::PathSeg::Num(i.to_string())]);
                    self.walk(item, (item.start, item.end), depth + 1, rules, path);
                    path.truncate(path.len() - 2);
                }
            }
            _ => {}
        }
    }
}

/// The template path of a `search_deep_keys` hit (keys as text, list indexes as numbers) as schema steps.
fn segs<'t>(t: &'t Node, path: &[String]) -> Option<Vec<Seg<'t>>> {
    let mut node = t;
    let mut out = Vec::with_capacity(path.len());
    for p in path {
        if node.is_seq() {
            let i: usize = p.parse().ok()?;
            node = node.items().get(i)?;
            out.push(Seg::Index(i));
        } else {
            let e = node.entries().iter().rev().find(|(k, _)| crate::graph::kstr(k) == Some(p.as_str()))?;
            node = &e.1;
            out.push(Seg::Key(e));
        }
    }
    Some(out)
}

/// `Template.get_conditions_from_path` (resource conditions included): condition name -> (seen True, seen False), in
/// insertion order. `Err(None)` where cfn-lint would raise or keys a condition that is not a string (left silent);
/// `Err(Some(class))` for a condition that is a mapping or a list: `results.get(value[0])` raises "unhashable type".
fn path_conditions(t: &Node, path: &[Seg]) -> Result<Vec<(String, [bool; 2])>, Option<&'static str>> {
    let mut res: Vec<(String, [bool; 2])> = Vec::new();
    let mut add = |name: &str, b: [bool; 2]| match res.iter_mut().find(|(n, _)| n == name) {
        Some((_, s)) => *s = [s[0] || b[0], s[1] || b[1]],
        None => res.push((name.to_string(), b)),
    };
    let mut node = t;
    for (i, seg) in path.iter().enumerate() {
        if let Seg::Key(e) = seg
            && node.is_map()
            && crate::graph::kstr(&e.0) == Some("Fn::If")
        {
            let b = match path.get(i + 1) {
                None => Some([true, true]),
                Some(Seg::Index(1)) => Some([true, false]),
                Some(Seg::Index(2)) => Some([false, true]),
                _ => None,
            };
            if let (Some(b), Some(v)) = (b, crate::graph::child(node, "Fn::If"))
                && v.is_seq()
                && v.items().len() == 3
            {
                match py(&v.items()[0]) {
                    Py::Str(s) => add(&s, b),
                    Py::Dict(_) | Py::List(_) => return Err(Some(crate::rules_solo::type_name(&v.items()[0]))),
                    _ => return Err(None),
                }
            }
        }
        node = match seg {
            Seg::Key(e) => &e.1,
            Seg::Index(i) => node.items().get(*i).ok_or(None)?,
        };
    }
    if let (Some(Seg::Key(section)), Some(Seg::Key(source))) = (path.first(), path.get(1))
        && matches!(crate::graph::kstr(&section.0), Some("Resources" | "Outputs"))
    {
        if !source.1.is_map() {
            return Err(None);
        }
        // cfn-lint 1.64: an empty `Condition` does not gate the resource
        if let Some(c) = source.1.get("Condition").and_then(crate::graph::sval).filter(|c| !c.is_empty()) {
            add(c, [true, false]);
        }
    }
    Ok(res)
}

/// W1001 (`RelationshipConditions`): a Ref, Fn::GetAtt or Fn::Sub (graph edges out of Resources and Outputs) to a
/// resource with a `Condition` that the conditions on the way to the reference do not imply. Silent where cfn-lint
/// would raise (resources that are not mappings or have a non-string Type, names holding
/// `Output-`) and where a condition is not ported (`rules_resources::implies`).
fn w1001(t: &Node, out: &mut Vec<Finding>) {
    use crate::graph::{child, find_parameter, kstr, sval, truthy};
    if !reported("W1001") || crate::graph::Graph::build(t).is_none() {
        return;
    }
    let Some(resources) = t.get("Resources").filter(|r| r.is_map()) else { return };
    // an edge to a resource the graph has no node for raises (`rules_raise::w1001` prints the E0002)
    let mut raised = Vec::new();
    // `Outputs` that is no mapping adds no node (`_add_outputs` returns): the rule still runs (rut 09-W1001); its own
    // `Ref`s and `GetAtt`s would start bare "Nones/<i>/..." paths, not ported: silent only then
    fn edges_in(n: &Node) -> bool {
        n.entries().iter().any(|(k, v)| matches!(k.as_str(), Some("Ref" | "Fn::GetAtt" | "Fn::Sub")) || edges_in(v)) || n.items().iter().any(edges_in)
    }
    if t.get("Outputs").is_some_and(|o| !o.is_map() && edges_in(o)) || crate::rules_raise::w1001(t, &mut raised).is_some() && !raised.is_empty() {
        return;
    }
    // a resource whose `Type` is not a string gets no node: the edges out of it create a bare one, whose `type` is
    // None, so the path starts "Nones" (not in the template: no conditions, no suppression, position 1:1; lot 213)
    let bare = |path: &[String]| path[0] == "Resources" && child(resources, &path[1]).is_some_and(|r| r.is_map() && r.get("Type").is_some_and(|ty| sval(ty).is_none()));
    let is_resource = |n: &str| child(resources, n).is_some_and(truthy);
    let names: Vec<String> = t.get("Conditions").filter(|c| c.is_map()).map(|c| c.entries().iter().filter_map(|(k, _)| kstr(k).map(String::from)).collect()).unwrap_or_default();
    let mut edges: Vec<(Vec<String>, &str, String)> = Vec::new();
    for (path, v) in crate::graph::deep(t, "Ref") {
        if let Some(to) = sval(v).filter(|n| is_resource(n)) {
            edges.push((path, "Ref", to.to_string()));
        }
    }
    for (path, v) in crate::graph::deep(t, "Fn::GetAtt") {
        if v.is_seq()
            && v.items().len() == 2
            && let Some(to) = sval(&v.items()[0]).filter(|n| is_resource(n))
        {
            edges.push((path.clone(), "GetAtt", to.to_string()));
        }
        if let Some(s) = sval(v).filter(|s| s.contains('.')) {
            let to = s.split('.').next().unwrap_or("");
            if is_resource(to) {
                edges.push((path, "GetAtt", to.to_string()));
            }
        }
    }
    for (path, v) in crate::graph::deep(t, "Fn::Sub") {
        let (text, vars) = match v.items() {
            [] if v.is_seq() => continue,
            [a, b] => (sval(a), Some(b)),
            [a, ..] => (sval(a), None),
            [] => (sval(v), None),
        };
        for name in find_parameter(text.unwrap_or("")) {
            let held = vars.is_some_and(|v| match &v.kind {
                Kind::Map(m) => m.iter().any(|(k, _)| kstr(k) == Some(name)),
                Kind::Seq(s) => s.iter().any(|x| sval(x) == Some(name)),
                Kind::Scalar { .. } => sval(v).is_some_and(|s| s.contains(name)),
            });
            let target = name.split('.').next().unwrap_or("");
            if !held && is_resource(target) {
                edges.push((path.clone(), if name.contains('.') { "GetAtt" } else { "Ref" }, target.to_string()));
            }
        }
    }
    // `graph.edges.data()` of a networkx MultiDiGraph: by source node (resources, then parameters, then outputs, in
    // template order), then by target in the order that source first pointed at it (its `DependsOn` edges come
    // first), then by insertion (Ref, GetAtt, Sub): 09/12 order check, lot 207 lo/000366
    let first_edge: Vec<String> = edges.iter().filter(|(p, _, _)| p.len() >= 2 && bare(p)).map(|(p, _, _)| p[1].clone()).fold(Vec::new(), |mut v, n| {
        if !v.contains(&n) {
            v.push(n);
        }
        v
    });
    let rank = |path: &[String]| -> usize {
        if bare(path) {
            return usize::MAX / 4 * 3 + first_edge.iter().position(|n| *n == path[1]).unwrap_or(0);
        }
        let section = if path[0] == "Resources" { resources.entries() } else { t.get("Outputs").map(Node::entries).unwrap_or_default() };
        let i = section.iter().position(|(k, _)| kstr(k) == Some(path[1].as_str())).unwrap_or(usize::MAX / 4);
        if path[0] == "Resources" { i } else { usize::MAX / 2 + i }
    };
    let mut targets: Vec<(String, Vec<String>)> = Vec::new();
    for (path, _, to) in &edges {
        if path.len() < 2 {
            continue;
        }
        let src = format!("{}/{}", path[0], path[1]);
        let list = match targets.iter_mut().position(|(s, _)| *s == src) {
            Some(i) => &mut targets[i].1,
            None => {
                let mut deps: Vec<String> = Vec::new();
                if path[0] == "Resources"
                    && !bare(path)
                    && let Some(d) = child(resources, &path[1]).and_then(|r| r.get("DependsOn"))
                {
                    let items: Vec<&Node> = if d.is_seq() { d.items().iter().collect() } else { vec![d] };
                    deps.extend(items.into_iter().filter_map(sval).filter(|n| is_resource(n)).map(String::from));
                }
                targets.push((src, deps));
                &mut targets.last_mut().expect("pushed").1
            }
        };
        if !list.contains(to) {
            list.push(to.clone());
        }
    }
    let mut keyed: Vec<(usize, usize, usize)> = edges.iter().enumerate().map(|(i, (path, _, to))| {
        if path.len() < 2 {
            return (usize::MAX, 0, i);
        }
        let src = format!("{}/{}", path[0], path[1]);
        let t_rank = targets.iter().find(|(s, _)| *s == src).and_then(|(_, l)| l.iter().position(|x| x == to)).unwrap_or(0);
        (rank(path), t_rank, i)
    }).collect();
    keyed.sort();
    let mut slots: Vec<Option<(Vec<String>, &str, String)>> = edges.into_iter().map(Some).collect();
    let edges: Vec<(Vec<String>, &str, String)> = keyed.into_iter().filter_map(|(_, _, i)| slots[i].take()).collect();
    let mut found: Vec<Finding> = Vec::new();
    let mut crashed: Vec<&'static str> = Vec::new();
    for (path, label, to) in edges {
        if !matches!(path[0].as_str(), "Resources" | "Outputs") || path[1].contains("Output-") {
            continue;
        }
        let source = &path[..path.len() - 1];
        let Some(steps) = segs(t, source) else { continue };
        let nones = bare(&path);
        // `is_resource_available` reads the path's conditions before the resource's own: a crash there ends the rule
        let conds = if nones { Vec::new() } else { match path_conditions(t, &steps) {
            Ok(c) => c,
            Err(class) => {
                crashed.extend(class);
                continue;
            }
        } };
        // cfn-lint 1.64: CloudFormation creates a resource whose `Condition` is empty, so it is always available
        let Some(rc) = child(resources, &to).and_then(|r| r.get("Condition")).and_then(sval).filter(|c| !c.is_empty()) else { continue };
        if path[0] == "Resources" && !nones && crate::graph::child(resources, &path[1]).filter(|r| crate::rules_misc::has_type(r)).and_then(|r| r.get("Metadata")).and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("ignore_checks")).is_some_and(|l| l.items().iter().any(|x| x.as_str() == Some("W1001"))) {
            continue;
        }
        let always = if names.iter().any(|n| n == rc) { crate::conditions::always_true(rc) } else { Some(false) };
        let scenario: Option<Vec<(String, bool)>> = match always {
            None => continue,
            Some(true) => None,
            Some(false) if conds.is_empty() => Some(vec![]),
            Some(false) => match conds.iter().find(|(n, _)| n == rc).map(|(_, s)| *s) {
                Some([true, _]) => None,
                Some([false, true]) => Some(vec![]),
                _ if conds.iter().any(|(_, s)| s[0] && s[1]) => None,
                _ => {
                    let sc: Vec<(String, bool)> = conds.iter().map(|(n, s)| (n.clone(), s[0])).collect();
                    match crate::rules_resources::implies(&sc, rc) {
                        Some(false) => Some(sc),
                        _ => None,
                    }
                }
            },
        };
        let Some(sc) = scenario else { continue };
        let Some((start, end)) = (if nones { Some((Pos { line: 1, col: 1 }, Pos { line: 1, col: 2 })) } else { crate::schema::location(t, &steps) }) else { continue };
        let text: Vec<String> = std::iter::once((rc.to_string(), false)).chain(sc).map(|(k, v)| format!("when condition '{}' is {}", k, if v { "True" } else { "False" })).collect();
        let shown = if nones { std::iter::once("Nones").chain(source[1..].iter().map(String::as_str)).collect::<Vec<_>>().join("/") } else { source.join("/") };
        let message = format!("{label} to resource {} that may not be available {} at {}", py_repr(&to), text.join(" and "), shown);
        if found.iter().any(|f| f.start == start && f.message == message) {
            continue;
        }
        let segs_out = steps.iter().map(|s| match s {
            Seg::Key(e) => crate::rules::seg_key(&e.0),
            Seg::Index(i) => (*i).into(),
        });
        found.push(Finding { path: Some(segs_out.collect()), parent: None, rule: "W1001", message, start, end });
    }
    // the rule raised: E0002 alone (pc_70, mut 202/000850); two classes depend on networkx's edge order, left silent
    if let Some(first) = crashed.first() {
        if crashed.iter().all(|c| c == first) {
            out.push(crate::rules_solo::raised("W1001", format!("unhashable type: '{first}'")));
        }
        return;
    }
    out.extend(found);
}

/// W1028 (`IfUnsatisfiable`, child of `If.fn_if`): branch `i` of a well-formed `Fn::If` naming condition `name` cannot
/// be reached under the facts pinned on the way (the resource's `Condition` for `Properties`, the output's for
/// `Value`, enclosing `Fn::If` branches; a pin that would be unsatisfiable is not taken, as cfn-lint falls back to the
/// unpinned context). The message lists those pins as cfn-lint's `Unsatisfiable` does. None where unsure.
/// The finding is built whether or not W1028 is reported: cfn-lint 1.63 does not descend into such a branch.
pub fn if_unreachable<'t>(name: &str, i: usize, entry: &'t (Node, Node), ctx: &Ctx<'t>) -> Option<VError<'t>> {
    let names = crate::rules_resources::conditions()?;
    if !names.iter().any(|n| n == name) {
        return None;
    }
    let mut pins: Vec<(String, bool)> = Vec::new();
    let pin = |pins: &mut Vec<(String, bool)>, c: &str, v: bool| -> Option<()> {
        if !names.iter().any(|n| n == c) || pins.iter().any(|p| p.0 == c) {
            return Some(());
        }
        let mut next = pins.clone();
        next.push((c.to_string(), v));
        if crate::rules_resources::satisfiable(&next)? {
            *pins = next;
        }
        Some(())
    };
    if let (Some(Seg::Key(sec)), Some(Seg::Key(src)), Some(Seg::Key(third))) = (ctx.path.first(), ctx.path.get(1), ctx.path.get(2)) {
        let at = |n: &Node, s: &str| matches!(py(n), Py::Str(x) if x == s);
        let cond = graph_child(&src.1, "Condition");
        if at(&sec.0, "Resources") && at(&third.0, "Properties") {
            if let Some(Py::Str(c)) = cond.map(py) {
                pin(&mut pins, &c, true)?;
            }
        } else if at(&sec.0, "Outputs") && at(&third.0, "Value") {
            match cond.map(py) {
                Some(Py::Str(c)) => pin(&mut pins, &c, true)?,
                Some(_) if cond.is_some_and(crate::graph::truthy) => return None,
                _ => {}
            }
        }
    }
    for w in ctx.path.windows(2) {
        if let [Seg::Key(e), Seg::Index(j @ (1 | 2))] = w
            && matches!(py(&e.0), Py::Str(k) if k == "Fn::If")
            && let Some(Py::Str(c)) = e.1.items().first().map(py)
        {
            pin(&mut pins, &c, *j == 1)?;
        }
    }
    let v = i == 1;
    let current = pins.iter().find(|p| p.0 == name).map(|p| p.1);
    if current == Some(v) {
        return None;
    }
    if current.is_none() {
        let mut next = pins.clone();
        next.push((name.to_string(), v));
        if crate::rules_resources::satisfiable(&next)? {
            return None;
        }
    }
    let b = |x: bool| if x { "True" } else { "False" };
    let mut message = format!("['Fn::If', {i}] is not reachable. When setting condition {} to {}", py_repr(name), b(v));
    if let Some(c) = current {
        message += &format!(" from current status {}", b(c));
    }
    let rest: Vec<String> = names.iter().filter(|n| n.as_str() != name).filter_map(|n| pins.iter().find(|p| &p.0 == n).map(|p| format!("condition {} is {}", py_repr(n), b(p.1)))).collect();
    if !rest.is_empty() {
        message += &format!(". Where existing status for {}", rest.join(" and "));
    }
    let mut e = VError::new(message);
    e.path.push_back(Seg::Key(entry));
    e.path.push_back(Seg::Index(i));
    e.rule = Some("W1028");
    Some(e)
}

fn graph_child<'a>(n: &'a Node, key: &str) -> Option<&'a Node> {
    crate::graph::child(n, key)
}

/// W8003 over `Conditions` and `Rules` of the template as linted (`t`); W1001 and W1028 too.
pub fn run(t: &Node, out: &mut Vec<Finding>) {
    // a moved finding goes where cfn-lint made it: after the rule's findings placed before the `Ref` it came from
    // (09/12 order check: lot 206 lo/000514)
    for (f, origin) in MOVED.with(|m| std::mem::take(&mut *m.borrow_mut())) {
        if !out.iter().any(|o| o.rule == f.rule && o.start == f.start && o.message == f.message) && !(f.rule == "I1022" && i1022_ignored(t, &f)) {
            let key = |p: Pos| (p.line, p.col);
            let same: Vec<usize> = (0..out.len()).filter(|&i| out[i].rule == f.rule).collect();
            let at = match same.iter().rev().find(|&&i| key(out[i].start) < key(origin)) {
                Some(&i) => i + 1,
                None => same.first().copied().unwrap_or(out.len()),
            };
            out.insert(at, f);
        }
    }
    i1022_ids(t, out);
    w1001(t, out);
    if !reported("W8003") {
        return;
    }
    let mut w = W8003 { template: t, swapped: HashSet::new(), out };
    if let Some(c) = t.get("Conditions").filter(|c| c.is_map()) {
        for (k, v) in c.entries() {
            if matches!(py(k), Py::Str(_)) {
                let _ = collect_swaps(v, &mut w.swapped);
            }
        }
        // inside E8001's walk of the conditions: `additionalProperties`, a Python set (09/12 order check)
        let keys: Vec<Option<String>> = c.entries().iter().map(|(k, _)| match py(k) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect();
        let order = crate::pyhash::set_order(&keys).filter(|o| o.len() == keys.len()).unwrap_or_else(|| (0..keys.len()).collect());
        for i in order {
            let (k, v) = &c.entries()[i];
            if matches!(py(k), Py::Str(_)) {
                w.walk(v, (k.start, k.end), 0, false, &mut vec!["Conditions".into(), crate::rules::seg_key(k)]);
            }
        }
    }
    // `Rules/*/RuleCondition` and `Rules/*/Assertions/*/Assert`
    let key = |m: &Node, name: &str| m.entries().iter().find(|(k, _)| k.as_str() == Some(name) && matches!(py(k), Py::Str(_))).map(|(k, v)| (k.start, k.end, v.clone()));
    for (name, rule) in t.get("Rules").filter(|r| r.is_map()).map(Node::entries).unwrap_or_default() {
        if !rule.is_map() {
            continue;
        }
        if let Some((s, e, v)) = key(rule, "RuleCondition") {
            w.walk(&v, (s, e), 0, true, &mut vec!["Rules".into(), crate::rules::seg_key(name), "RuleCondition".into()]);
        }
        let asserts = key(rule, "Assertions").map(|(_, _, v)| v).filter(Node::is_seq);
        for (i, a) in asserts.as_ref().map(Node::items).unwrap_or_default().iter().enumerate() {
            if let Some((s, e, v)) = a.is_map().then(|| key(a, "Assert")).flatten() {
                let path = vec!["Rules".into(), crate::rules::seg_key(name), "Assertions".into(), crate::rules::PathSeg::Num(i.to_string()), "Assert".into()];
                w.walk(&v, (s, e), 0, true, &mut path.clone());
            }
        }
    }
}

/// `(line, column)` of a position, for ordering.
fn lc(p: Pos) -> (usize, usize) {
    (p.line, p.col)
}

/// A value written as a short-form tag (`!Sub x`): its key was made with the value's own span.
fn short(k: &Node, v: &Node) -> bool {
    k.start == v.start && k.end == v.end
}

/// Whether the value of `(k, v)` carries marks in cfn-lint's decoded template: strings, lists and mappings do;
/// numbers, booleans and null do not, nor the plain value a short-form tag wraps (only `!GetAtt [..]` gets a marked list).
fn marked_value(k: &Node, v: &Node) -> bool {
    if short(k, v) {
        return v.is_seq() && k.as_str() == Some("Fn::GetAtt");
    }
    !matches!(v.kind, Kind::Scalar { .. }) || v.as_str().is_some()
}

/// An item of the list `s`: the parts `!GetAtt a.b` split into share the scalar's span and are plain strings.
fn marked_item(s: &Node, x: &Node) -> bool {
    !matches!(x.kind, Kind::Scalar { .. }) || (x.as_str().is_some() && !short(s, x))
}

/// `_alias_path`: the path of the value an alias at `at` stands in for, descending through the nodes whose span
/// holds it (in a mapping, the last key that starts before it; keys without marks start where their mapping does).
fn alias_path<'t>(root: &'t Node, at: Pos) -> Vec<crate::rules_sections::Step<'t>> {
    use crate::rules_sections::Step;
    let spans = |n: &Node, q: Pos| lc(n.start) <= lc(q) && lc(q) < lc(n.end);
    let (mut path, mut node) = (Vec::new(), root);
    loop {
        let (child, marked) = match &node.kind {
            Kind::Map(entries) => {
                let mut best: Option<(Pos, &(Node, Node))> = None;
                for e in entries {
                    let ks = if e.0.as_str().is_some() { e.0.start } else { node.start };
                    if lc(ks) <= lc(at) && spans(node, ks) && best.is_none_or(|(b, _)| lc(ks) > lc(b)) {
                        best = Some((ks, e));
                    }
                }
                let Some((_, (k, v))) = best else { return path };
                path.push(Step::Key(k));
                (v, marked_value(k, v))
            }
            Kind::Seq(items) => {
                let Some(i) = items.iter().position(|x| marked_item(node, x) && spans(x, at)) else { return path };
                path.push(Step::Index(i));
                (&items[i], true)
            }
            Kind::Scalar { .. } => return path,
        };
        if !marked || !spans(child, at) {
            return path;
        }
        node = child;
    }
}

/// The runner's `_check_metadata_directives`: a resource listing the rule in its `ignore_checks` drops the
/// rule's matches under `Resources/<that resource>` and every match whose path is shorter than two.
fn directive_drops(t: &Node, rule: &str, path: &[crate::rules_sections::Step]) -> bool {
    use crate::rules_sections::Step;
    let config = |n: &Node| n.get("Metadata").filter(|m| m.is_map()).and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).cloned();
    let resources = t.get("Resources").map(Node::entries).unwrap_or_default();
    let ignoring: Vec<&Node> = resources
        .iter()
        .filter(|(_, r)| r.is_map() && crate::rules_misc::has_type(r) && config(r).and_then(|c| c.get("ignore_checks").cloned()).is_some_and(|l| l.items().iter().any(|x| x.as_str() == Some(rule))))
        .map(|(k, _)| k)
        .collect();
    if ignoring.is_empty() || config(t).and_then(|c| c.get("mandatory_checks").cloned()).is_some_and(|m| m.items().iter().filter_map(Node::as_str).any(|p| rule.starts_with(p))) {
        return false;
    }
    match path {
        [Step::Key(first), Step::Key(second), ..] => first.as_str() == Some("Resources") && ignoring.iter().any(|k| k.py_key() == second.py_key()),
        [_, _, ..] => false,
        _ => true,
    }
}

fn found_at(rule: &'static str, path: &[crate::rules_sections::Step], message: String, start: Pos, end: Pos) -> Finding {
    use crate::rules_sections::Step;
    let segs = path.iter().map(|s| match s {
        Step::Key(k) => crate::rules::seg_key(k),
        Step::Name(n) => (*n).into(),
        Step::Index(i) => (*i).into(),
    });
    Finding { path: Some(segs.collect()), parent: None, rule, message, start, end }
}

/// The mappings `UsingMerge` reports, in its order: a mapping that used `<<` (a copy made by an alias keeps its span),
/// not the plain dict a short-form tag wraps nor the tag's own one-key mapping.
fn merge_paths<'t>(n: &'t Node, inner: bool, spans: &[(Pos, Pos)], path: &mut Vec<crate::rules_sections::Step<'t>>, hits: &mut Vec<Vec<crate::rules_sections::Step<'t>>>) {
    use crate::rules_sections::Step;
    match &n.kind {
        Kind::Map(entries) => {
            let wrapper = matches!(entries.as_slice(), [(k, v)] if short(k, v) && v.start == n.start && v.end == n.end);
            if !inner && !wrapper && spans.contains(&(n.start, n.end)) {
                hits.push(path.clone());
            }
            for (k, v) in entries {
                path.push(Step::Key(k));
                merge_paths(v, short(k, v), spans, path, hits);
                path.pop();
            }
        }
        Kind::Seq(items) => {
            for (i, x) in items.iter().enumerate() {
                path.push(Step::Index(i));
                merge_paths(x, false, spans, path, hits);
                path.pop();
            }
        }
        Kind::Scalar { .. } => {}
    }
}

/// W1100 (`UsingMerge`) and W1101 (`UsingAlias`) from what the loader recorded. `template` is the template as
/// written (alias paths are taken there, at load), `t` what the rules see. Once a transform runs W1100 is quiet:
/// LanguageExtensions rebuilds the mappings without the merge flag (SAM keeps some: not ported, a miss).
pub fn yaml(template: &Node, t: &Node, out: &mut Vec<Finding>) {
    let sam = template.get("Transform").is_some_and(|x| x.items().iter().chain(Some(x)).any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")));
    crate::load::marks(|m| {
        if reported("W1100") && std::ptr::eq(template, t) && !m.merges.is_empty() {
            let mut hits = Vec::new();
            merge_paths(t, false, &m.merges, &mut Vec::new(), &mut hits);
            for path in hits {
                if !directive_drops(t, "W1100", &path) {
                    let (start, end) = crate::rules_sections::locate(t, &path);
                    let message = "This code is using yaml marge capabilities and can only be deployed using the 'package' cli command".to_string();
                    out.push(found_at("W1100", &path, message, start, end));
                }
            }
        }
        if reported("W1101") && !sam {
            for (name, start, end) in &m.aliases {
                let path = alias_path(template, *start);
                if !directive_drops(t, "W1101", &path) {
                    let message = format!("YAML alias '*{name}' is rejected by CloudFormation unless the template is first processed by the 'package' cli command or AWS SAM");
                    out.push(found_at("W1101", &path, message, *start, *end));
                }
            }
        }
    });
}

const DYN_ALL: &str = r#"{"prefixItems": [{"type": "string", "const": "resolve"}, {"type": "string", "enum": ["ssm", "ssm-secure", "secretsmanager"]}], "minItems": 3}"#;
const DYN_SSM: &str = r#"{"prefixItems": [{"type": "string", "const": "resolve"}, {"type": "string", "enum": ["ssm", "ssm-secure"]}, {"type": "string", "pattern": "[a-zA-Z0-9_.\\-/]+"}, {"type": "string", "pattern": "\\d+"}], "maxItems": 4, "type": "array"}"#;
const DYN_SM: &str = r#"{"prefixItems": [{"type": "string", "const": "resolve"}, {"type": "string", "const": "secretsmanager"}, {"type": "string", "pattern": "[ -~]*"}, {"type": "string", "enum": ["SecretString", ""]}, {"type": "string"}, {"type": "string"}, {"type": "string"}], "minItems": 3, "maxItems": 7, "type": "array"}"#;
const DYN_SM_ARN: &str = r#"{"prefixItems": [{"type": "string", "const": "resolve"}, {"type": "string", "const": "secretsmanager"}, {"type": "string", "const": "arn"}, {"type": "string"}, {"type": "string"}, {"type": "string"}, {"type": "string"}, {"type": "string", "const": "secret"}, {"type": "string"}, {"type": "string", "enum": ["SecretString", ""]}, {"type": "string"}, {"type": "string"}, {"type": "string"}], "minItems": 9, "maxItems": 13, "type": "array"}"#;

/// The errors of one of `DynamicReference`'s schemas (`_all`, `_ssm`, `_secrets_manager`, `_secrets_manager_arn`) on
/// the parts of a reference, cleaned into E1050 (`_clean_errors`: no path).
fn dyn_schema<'t>(which: usize, parts: &[&str], ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static SCHEMAS: std::sync::OnceLock<[Json; 4]> = std::sync::OnceLock::new();
    let schemas = SCHEMAS.get_or_init(|| [DYN_ALL, DYN_SSM, DYN_SM, DYN_SM_ARN].map(|t| crate::schema::parse_json(t).expect("dynamic reference schema")));
    let schema = &schemas[which];
    let p = Pos::default();
    let items = parts.iter().map(|x| Node { kind: Kind::Scalar { value: x.to_string(), plain: false }, start: p, end: p }).collect();
    let node = Node { kind: Kind::Seq(items), start: p, end: p };
    let inst = Inst { node: &node, flat: false, novalue: false, scenario: None };
    let mut c = ctx.clone();
    c.add_cfn_lint_keyword = false;
    let errs = Validator::new(schema, &crate::rules_schema::Registry).iter_errors(inst, schema, &c);
    errs.into_iter()
        .map(|e| {
            let mut out = VError::new(e.message);
            out.keyword = e.keyword;
            out.rule = Some("E1050");
            out
        })
        .collect()
}

/// `DynamicReference.dynamicReference` (E1050) with its children E1027, E1051 (`rules_res2::e1051`) and W1051, on a
/// string that holds `{{resolve:...}}` (`REGEX_DYN_REF` has one group, so one reference per string).
pub fn dynamic_reference<'t>(s: &str, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    let Some(v) = crate::rules_res2::dyn_ref_group(s) else { return Vec::new() };
    let parts: Vec<&str> = v.split(':').collect();
    let all = dyn_schema(0, &parts, ctx);
    if !all.is_empty() {
        return if reported("E1050") { all } else { Vec::new() };
    }
    let error = |rule: &'static str, message: String| {
        let mut e = VError::new(message);
        e.rule = Some(rule);
        e
    };
    let mut out = Vec::new();
    let which = match parts[1] {
        "ssm" => 1,
        "ssm-secure" => {
            const EXCEPTIONS: [&str; 11] = [
                "Resources/AWS::DirectoryService::MicrosoftAD/Properties/Password",
                "Resources/AWS::DirectoryService::SimpleAD/Properties/Password",
                "Resources/AWS::ElastiCache::ReplicationGroup/Properties/AuthToken",
                "Resources/AWS::IAM::User/Properties/LoginProfile/Password",
                "Resources/AWS::KinesisFirehose::DeliveryStream/Properties/RedshiftDestinationConfiguration/Password",
                "Resources/AWS::OpsWorks::App/Properties/AppSource/Password",
                "Resources/AWS::OpsWorks::Stack/Properties/RdsDbInstances/*/DbPassword",
                "Resources/AWS::OpsWorks::Stack/Properties/CustomCookbooksSource/Password",
                "Resources/AWS::RDS::DBCluster/Properties/MasterUserPassword",
                "Resources/AWS::RDS::DBInstance/Properties/MasterUserPassword",
                "Resources/AWS::Redshift::Cluster/Properties/MasterUserPassword",
            ];
            if reported("E1027") && !EXCEPTIONS.contains(&ctx.cfn_path.join("/").as_str()) {
                out.push(error("E1027", format!("Dynamic reference {} to SSM secure strings can only be used in resource properties", py_repr(v))));
            }
            1
        }
        _ => {
            out.extend(crate::rules_res2::e1051(s, ctx));
            let p = &ctx.path;
            // in Fn::Sub only `^(\\")?{{resolve:secretsmanager:.*}}(\\")?$` (re.match; `.` stops at a line break)
            let sub_ok = || {
                let t = s.strip_suffix('\n').unwrap_or(s);
                let t = t.strip_prefix("\\\"").unwrap_or(t);
                !t.contains('\n') && t.starts_with("{{resolve:secretsmanager:") && (t.ends_with("}}") || t.ends_with("}}\\\""))
            };
            if reported("W1051") && (p.last().is_none_or(|l| !l.is("Fn::Sub")) || sub_ok()) && p.len() >= 3 && p[0].is("Resources") && p[2].is("Properties") {
                for field in ["SecretArn", "SecretARN", "SecretsManagerSecretId", "SecretsManagerOracleAsmSecretId", "SecretsManagerSecurityDbEncryptionSecretId", "SecretsManagerConfiguration"] {
                    if p.iter().any(|x| x.is(field)) {
                        out.push(error("W1051", format!("Dynamic reference {} to secrets manager when the field {} expects the ARN to the secret and not the secret", py_repr(v), py_repr(field))));
                    }
                }
            }
            if parts[2] == "arn" { 3 } else { 2 }
        }
    };
    if reported("E1050") {
        out.extend(dyn_schema(which, &parts, ctx));
    }
    out
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output on the same text (snip36/s1.yaml, s2.yaml).
    use crate::load::load;

    fn lint(text: &str, rule: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut v: Vec<String> = crate::rules::run(&t).iter().filter(|f| f.rule == rule).map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message)).collect();
        v.sort();
        v
    }

    #[test]
    fn ref_resolved() {
        // tests/fnval/a.out: cfn-lint 1.61.0 (-f parseable, snip40), every W1030 line (50:7, a `Ref`
        // in an `Fn::If` branch whose condition compares no parameter of it, is reported since rut 13/14-W1030)
        let mut want: Vec<String> = include_str!("../tests/fnval/a.out").lines().filter(|l| l.contains(":W1030:")).map(|l| l.replacen("a.yaml:", "", 1).replacen(":W1030:", ":", 1)).collect();
        want.sort();
        assert_eq!(want.len(), 5);
        assert_eq!(lint(include_str!("../tests/fnval/a.yaml"), "W1030"), want);
    }

    #[test]
    fn other_functions_resolved() {
        // tests/fnval/b.out: cfn-lint 1.61.0 -f parseable --include-checks I --include-experimental
        // (snip45/b.yaml); E3019 (a Python set in the message) is not this file's; I1022
        // (level I, off in `rules::run`) is checked by the ledger run with every rule on
        for rule in ["W1032", "W1033", "W1034", "W1035", "W1036", "W1053", "W1054"] {
            let mut want: Vec<String> = include_str!("../tests/fnval/b.out").lines().filter(|l| l.contains(&format!(":{rule}:"))).map(|l| l.replacen("b.yaml:", "", 1).replacen(&format!(":{rule}:"), ":", 1)).collect();
            want.sort();
            assert!(!want.is_empty(), "{rule}");
            assert_eq!(lint(include_str!("../tests/fnval/b.yaml"), rule), want, "{rule}");
        }
    }

    #[test]
    fn sub_unneeded() {
        let y = "Conditions:\n  J: !Equals [!Sub \"abc\", abc]\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: !Sub \"${!abc}\"\n      DelaySeconds: !Sub \"5\"\n      Tags:\n        - Key: !Sub \"k\"\n          Value: v\n      KmsMasterKeyId: !Sub [\"abc\", {}]\n      RedrivePolicy:\n        Fn::Sub:\n          - \"a${!b}\"\n          - {x: 1}\nOutputs:\n  O:\n    Value: !Sub [\"plain\", {a: b}]\n";
        let w = "'Fn::Sub' isn't needed because there are no variables";
        // KmsMasterKeyId: 'abc' fails the key pattern, so cfn-lint reports W1031 (not ported) and no W1020; the two-item
        // form sits on the key above (13:7, cfn-lint 1.63 hands W1020 the whole value)
        // cfn-lint also reports 2:3 (an item of a condition's Fn::Equals): this engine does not reach that `Fn::Sub`
        // yet (missed, not extra). 19:5 is an output Value, reached since E6001 opens `Outputs/*`.
        let want: Vec<String> = ["13:7:13:20", "19:5:19:10", "7:7:7:16", "8:7:8:19", "10:11:10:14"].iter().map(|p| format!("{p}:{w}")).collect();
        let mut want = want;
        want.sort();
        assert_eq!(lint(y, "W1020"), want);
    }

    #[test]
    fn sub_two_items_under_a_list() {
        // tests/w1019/*.out: cfn-lint 1.63.0 (-f parseable). The two-item form's findings sit on the last key of the
        // path: `"Fn::Join"` above a list, `"Value"` of a tag; findinmap: a mutant of pc-209 (lo/012754), `Fn::Sub` as a
        // `Fn::FindInMap` key under `AWS::LanguageExtensions` lands on `"Fn::FindInMap"`
        for (y, out) in [(include_str!("../tests/w1019/list.json"), include_str!("../tests/w1019/list.out")), (include_str!("../tests/w1019/findinmap.json"), include_str!("../tests/w1019/findinmap.out"))] {
            for rule in ["W1019", "W1020"] {
                let mut want: Vec<String> = out.lines().map(|l| l.splitn(7, ':').collect::<Vec<_>>()).filter(|p| p[5] == rule).map(|p| format!("{}:{}:{}:{}:{}", p[1], p[2], p[3], p[4], p[6])).collect();
                want.sort();
                assert_eq!(lint(y, rule), want, "{rule}");
            }
        }
    }

    #[test]
    fn equals_is_useful() {
        let y = "Parameters:\n  Env:\n    Type: String\n  L:\n    Type: CommaDelimitedList\nConditions:\n  A: !Equals [x, x]\n  B: !Equals [\"true\", true]\n  D: !Equals [1, \"1\"]\n  E: !Equals [a, b]\n  F: !Equals [!Ref Env, !Ref Env]\n  G: !Equals [!Ref Env, a]\n  H: {\"Fn::Equals\": [1.0, \"1.0\"]}\n  I: !Equals [false, \"true\"]\n  J: !And [!Equals [y, y], !Condition A]\n  K: !Equals [\"TRUE\", \"true\"]\n  M: !Equals [0, false]\n  N: !Equals [!Ref L, x]\n  P: !Equals [AWS::Region, AWS::Region]\nRules:\n  R1:\n    RuleCondition: !Equals [a, a]\n    Assertions:\n      - Assert: !Equals [b, b]\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n";
        assert_eq!(
            lint(y, "W8003"),
            [
                "10:3:10:4:['a', 'b'] will always return False",
                "11:3:11:4:[{'Ref': 'Env'}, {'Ref': 'Env'}] will always return True or False",
                "13:3:13:4:['1.0', 1.0] will always return True",
                "14:3:14:4:[False, 'true'] will always return False",
                "15:12:15:26:['y', 'y'] will always return True or False",
                "16:3:16:4:['TRUE', 'true'] will always return False",
                "17:3:17:4:[0, False] will always return False",
                "22:5:22:18:['a', 'a'] will always return True or False",
                "24:9:24:15:['b', 'b'] will always return True or False",
                "7:3:7:4:['x', 'x'] will always return True or False",
                "8:3:8:4:[True, 'true'] will always return True",
                "9:3:9:4:['1', 1] will always return True",
            ]
        );
    }

    /// oracle/cfn-lint-1.61.0.json on templates/good/core/conditions.yaml (W1001, W1028).
    #[test]
    fn relationship_and_unreachable_if() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/templates/good/core/conditions.yaml")).unwrap();
        assert_eq!(lint(&text, "W1001"), ["30:38:30:51:Ref to resource 'mySubnet' that may not be available when condition 'isPrimaryAndProduction' is False and when condition 'isDevelopment' is True at Resources/myInstance1/Properties/SubnetId/Fn::If/1"]);
        let unreachable = "['Fn::If', 2] is not reachable. When setting condition 'isPrimary' to False. Where existing status for condition 'isPrimaryAndProduction' is True";
        assert_eq!(lint(&text, "W1028"), [format!("44:19:44:29:{unreachable}"), format!("74:13:74:22:{unreachable}")]);
    }

    #[test]
    fn variables() {
        assert!(super::has_variable("${a}") && super::has_variable("${\n}") && !super::has_variable("${!a}") && !super::has_variable("${a\n}") && !super::has_variable("plain"));
    }
}

#[cfg(test)]
mod yaml_dyn_tests {
    // E1050 and E1027 are gated (CFNRS_UNPROVEN); `dynamic_references` only runs with it set

    //! Expected lines from cfn-lint 1.61.0 (corpus/cases W1100, E1027, E1050, W1051; snip60/b.yaml).
    fn lines(y: &str) -> Vec<String> {
        let t = crate::load::load(y).ok().flatten().unwrap();
        let mut v: Vec<String> = crate::rules::run(&t)
            .iter()
            .filter(|f| matches!(f.rule, "W1100" | "W1101" | "E1050" | "E1027" | "W1051"))
            .map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn merge_and_alias() {
        let y = "Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties: &p\n      TopicName: a\n  U:\n    Type: AWS::SNS::Topic\n    Properties:\n      <<: *p\n";
        assert_eq!(lines(y), [
            "8:5:8:15:W1100:This code is using yaml marge capabilities and can only be deployed using the 'package' cli command",
            "9:11:9:13:W1101:YAML alias '*p' is rejected by CloudFormation unless the template is first processed by the 'package' cli command or AWS SAM",
        ]);
        let bad = crate::load::load("Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties:\n      <<: abc\n").err().unwrap();
        assert_eq!(bad[0].message, "Template could not be parsed: while constructing a mapping\n  in \"<unicode string>\", line 5, column 7\nexpected a mapping or list of mappings for merging, but found scalar\n  in \"<unicode string>\", line 5, column 11");
    }

    #[test]
    fn dynamic_references() {
        if !crate::rules::unproven() {
            return;
        }
        let b = |v: &str| format!("Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: '{v}'\n");
        assert_eq!(lines(&b("{{resolve:ssm:/my/param:abc}}")), ["5:7:5:17:E1050:'abc' does not match '\\\\d+'"]);
        assert_eq!(lines(&b("{{resolve:ssm-secure:/my/param:1}}")), ["5:7:5:17:E1027:Dynamic reference 'resolve:ssm-secure:/my/param:1' to SSM secure strings can only be used in resource properties"]);
    }
}
