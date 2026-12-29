//! The resource rules that run on the schema engine, reached through the `cfnLint` keyword the way cfn-lint reaches
//! them: E1001 hands `Resources` to E3001 (`resources/Configuration.py`), whose `patternProperties` hands every resource
//! (`Resources/*`) to E3006 (`ResourceType.py`) and E3002 (`properties/Properties.py`). E3002 validates `Properties`
//! against the provider schema of the type ([`crate::providers`]) and its errors belong to the child rules of its
//! `rule_set` (E3003 required, E3012 type, E3030 enum, ...).
//!
//! What is not ported is left silent rather than guessed: the values of intrinsic functions (their keywords report
//! nothing here), `Fn::If` scenarios in group keywords, `format`, `configure_rules`,
//! YAML merge keys or `regions: [ALL_REGIONS]`, and E3006 on a resource whose condition may depend on the region.
use crate::load::{Kind, Node, Pos};
use crate::schema::{Ctx, FUNCTIONS, Inst, Json, Py, SWAP_PROPERTIES, SWAP_RESOURCES, Seg, VError, Validator, is_novalue, parse_json, py};
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::OnceLock;

/// Rules this module reports: 0 extra on the fixtures, the public templates and the 11,921 mutants (cfn-lint 1.61.0).
pub const PROVEN: [&str; 25] = [
    "E3001", "E3002", "E3003", "E3006", "E3008", "E3010", "E3011", "E3012", "E3014", "E3017", "E3018", "E3020", "E3021", "E3030", "E3031", "E3032", "E3033", "E3034", "E3037", "E3058", "E3065", "W3001", "I3037", "E3040", "E1101",
];
/// Ported, reported only with `CFNRS_UNPROVEN`. E3008, E3011 and E3065 left the gate on 08/12 (0 extra on all five checks;
/// E3008 and E3011 never appear on their own, their errors carry the parent's id).
pub const UNPROVEN: [&str; 0] = [];

pub fn reported(rule: &str) -> bool {
    PROVEN.contains(&rule) || (crate::rules::unproven() && UNPROVEN.contains(&rule))
}

const REGION: &str = "us-east-1";

thread_local! {
    /// `cfn.has_serverless_transform()` of the template being linted (set by [`prepare`]).
    static SAM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// cfn-lint 1.63 E3010 and I3010 count `Resources` as they will be after the SAM transform, when the template has it
/// (`post_sam_transform_resource_count` and `context.sam_generated_resources`).
pub fn resource_count(resources: &Node) -> usize {
    if !SAM.with(|c| c.get()) {
        return resources.entries().len();
    }
    let has = |n: Option<&Node>, k: &str| n.is_some_and(|n| n.get(k).is_some());
    let mut count = 0;
    let mut made: HashSet<String> = HashSet::new();
    let (mut rest, mut http) = (false, false);
    for (key, resource) in resources.entries() {
        let id = key.as_str().map_or_else(|| py(key).str(), str::to_string);
        let ty = resource.get("Type").and_then(Node::as_str).filter(|_| resource.is_map()).unwrap_or("");
        count += usize::from(ty != "AWS::Serverless::Connector");
        let props = resource.get("Properties").filter(|p| p.is_map());
        let function = ty == "AWS::Serverless::Function";
        if function || ty == "AWS::Serverless::StateMachine" {
            if !has(props, "Role") {
                made.insert(format!("{id}Role"));
            }
            let events = props.and_then(|p| p.get("Events")).filter(|e| e.is_map());
            for (name, event) in events.map_or(&[][..], Node::entries).iter().filter(|e| e.1.is_map()) {
                if function {
                    made.insert(format!("{id}{}Permission", name.as_str().map_or_else(|| py(name).str(), str::to_string)));
                }
                let api = event.get("Properties").filter(|p| p.is_map());
                match event.get("Type").and_then(Node::as_str) {
                    Some("Api") => rest |= !has(api, "RestApiId"),
                    Some("HttpApi") => http |= !has(api, "ApiId"),
                    _ => {}
                }
            }
        }
        if function {
            if has(props, "AutoPublishAlias") || has(props, "DeploymentPreference") {
                made.extend([format!("{id}.Version"), format!("{id}.Alias")]);
            }
            if has(props, "FunctionUrlConfig") {
                made.insert(format!("{id}Url"));
            }
            if let Some(dp) = props.and_then(|p| p.get("DeploymentPreference")).filter(|d| d.is_map())
                && dp.get("Enabled").is_none_or(|e| matches!(py(e), Py::Bool(true)))
            {
                made.extend(["ServerlessDeploymentApplication".to_string(), format!("{id}DeploymentGroup")]);
                if dp.get("Role").is_none() {
                    made.insert("CodeDeployServiceRole".to_string());
                }
            }
        }
        if ty == "AWS::Serverless::Api" {
            made.insert(format!("{id}Stage"));
            if has(props, "Domain") {
                made.insert(format!("{id}DomainName"));
            }
            if has(props, "Auth") {
                made.insert(format!("{id}UsagePlan"));
            }
        }
        if ty == "AWS::Serverless::HttpApi" {
            made.insert(format!("{id}Stage"));
        }
    }
    if rest {
        made.extend(["ServerlessRestApi".to_string(), "ServerlessRestApiStage".to_string()]);
    }
    if http {
        made.extend(["ServerlessHttpApi".to_string(), "ServerlessHttpApiStage".to_string()]);
    }
    for (key, _) in resources.entries() {
        if let Some(k) = key.as_str() {
            made.remove(k);
        }
    }
    count + made.len()
}

/// What the rules need from the whole template, set by [`prepare`] before the walk.
#[derive(Clone, Default)]
struct Facts {
    /// Nothing to check: `configure_rules` or YAML merge keys, which change what cfn-lint reports (not ported).
    /// A SAM template is checked as written, Globals folded in, like cfn-lint 1.61.0 does (`transforms/transform.py`).
    off: bool,
    /// The regions to check (`Metadata: cfn-lint: config: regions`, else us-east-1); `None` when they are written
    /// in a way not ported (`ALL_REGIONS`, not a list of strings): the region rules stay silent then.
    regions: Option<Vec<String>>,
    /// Some condition looks at `AWS::Region` or `AWS::Partition` (E3006 asks the solver per region: not ported).
    region_conditions: bool,
    /// The condition names cfn-lint's context holds (string keys of a `Conditions` mapping); `None`: not a mapping.
    conditions: Option<Vec<String>>,
    /// The conditions as formulas of `Fn::Equals` atoms (`Ref` of a parameter or pseudo parameter and a string), for
    /// [`condition_refs`]; the solvers live in `conditions.rs`.
    iformulas: Vec<(String, F)>,
    /// The conditions whose Equals all compare a `Ref` without `AllowedValues` (or two literals) and how many such
    /// Equals there are: where [`scenarios`] was proven, the only place it answers.
    plain: (Vec<String>, usize),
    iatoms: Vec<(String, String)>,
}

/// A condition as a formula of `Fn::Equals` atoms.
#[derive(Clone)]
enum F {
    Atom(usize),
    Not(Box<F>),
    And(Vec<F>),
    Or(Vec<F>),
}

/// `mandatory_checks` of the template, (resource key, `ignore_checks`) of each resource that has some.
type Ignores = (Vec<String>, Vec<(Node, Vec<String>)>);

thread_local! {
    /// The template's `mandatory_checks` and each resource's `ignore_checks` (key, ids), read once per template:
    /// asking the whole `Resources` mapping for every error made big templates quadratic (09/12).
    static IGNORES: RefCell<Ignores> = const { RefCell::new((Vec::new(), Vec::new())) };
    static FACTS: RefCell<Facts> = RefCell::new(Facts::default());
}

fn mentions(n: &Node, words: &[&str]) -> bool {
    match &n.kind {
        Kind::Scalar { value, .. } => words.iter().any(|w| value.contains(w)),
        Kind::Seq(s) => s.iter().any(|v| mentions(v, words)),
        Kind::Map(m) => m.iter().any(|(k, v)| mentions(k, words) || mentions(v, words)),
    }
}

fn mentions_key(n: &Node, key: &str) -> bool {
    n.entries().iter().any(|(k, v)| matches!(&k.kind, Kind::Scalar { value, plain: true } if value == key) || mentions_key(v, key)) || n.items().iter().any(|v| mentions_key(v, key))
}

/// Read the template-wide facts. Called once per template, before E1001 walks it.
pub fn prepare(template: &Node) {
    let sam = template.get("Transform").is_some_and(|x| if x.is_seq() { x.items().iter().any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")) } else { x.as_str() == Some("AWS::Serverless-2016-10-31") });
    SAM.with(|c| c.set(sam));
    let config = |n: &Node| -> Option<Node> { n.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).cloned() };
    let ids = |c: Option<Node>, key: &str| -> Vec<String> { c.and_then(|c| c.get(key).cloned()).map(|l| l.items().iter().filter_map(str_of).collect()).unwrap_or_default() };
    let mandatory = ids(config(template), "mandatory_checks");
    let ignores: Vec<(Node, Vec<String>)> = template.get("Resources").map(Node::entries).unwrap_or_default().iter()
        .filter(|(_, v)| v.is_map() && crate::rules_misc::has_type(v))
        .filter_map(|(k, v)| config(v).and_then(|c| c.get("ignore_checks").cloned()).map(|l| (k.clone(), l.items().iter().filter_map(str_of).collect::<Vec<_>>())))
        .filter(|(_, l)| !l.is_empty())
        .collect();
    IGNORES.with(|i| *i.borrow_mut() = (mandatory, ignores));
    // `configure_rules` (E3012 strict, E3031 exceptions) changes what the rules report: not ported
        // YAML merge keys (`<<`), which cfn-lint's loader merges and load.rs keeps as keys
    let off = mentions_key(template, "<<")
        || crate::providers::rule_config_unported(); // E3012 strict and E3031 exceptions are applied, the rest still silences
    let cli = crate::providers::cli_regions();
    let regions = match template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("regions")) {
        _ if !cli.is_empty() => Some(cli), // `-r` beats the template's own regions
        None => Some(vec![REGION.to_string()]),
        Some(list) if list.is_seq() && !list.items().is_empty() => {
            let names: Option<Vec<String>> = list.items().iter().map(str_of).collect();
            names.filter(|n| !n.iter().any(|r| r == "ALL_REGIONS"))
        }
        Some(_) => None,
    };
    let region_conditions = template.get("Conditions").is_some_and(|c| mentions(c, &["AWS::Region", "AWS::Partition"]));
    let conditions = match template.get("Conditions") {
        None => Some(Vec::new()),
        Some(c) if c.is_map() => Some(c.entries().iter().filter_map(|(k, _)| if let Py::Str(s) = py(k) { Some(s.to_string()) } else { None }).collect()),
        Some(_) => None,
    };
    let (iformulas, iatoms, _) = formulas(template, true);
    let (pf, pa, _) = formulas(template, false);
    let plain = (pf.into_iter().map(|(n, _)| n).collect(), pa.len());
    let allowed = allowed_values(template);
    let callowed = context_allowed(template);
    crate::conditions::prepare(template, &allowed, conditions.as_deref(), callowed.as_deref());
    FACTS.with(|f| *f.borrow_mut() = Facts { off, regions, region_conditions, conditions, iformulas, iatoms, plain });
}


/// The last definition of `name` in a mapping, as a Python dict keeps it.
fn last<'a>(map: &'a Node, name: &str) -> Option<&'a Node> {
    map.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == name)).map(|(_, v)| v)
}

/// `Conditions._init_parameters`: the parameters with a non-empty `AllowedValues` list, each with the text of the
/// scalar items (a list of only non-scalars is kept empty, as cfn-lint does).
fn allowed_values(template: &Node) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let Some(parameters) = template.get("Parameters").filter(|p| p.is_map()) else { return out };
    for (k, v) in parameters.entries() {
        let Py::Str(name) = py(k) else { continue };
        out.retain(|(n, _)| n.as_str() != name);
        let Some(list) = v.get("AllowedValues").filter(|l| v.is_map() && l.is_seq() && !l.items().is_empty()) else { continue };
        let text = |n: &Node| match py(n) {
            Py::Str(s) => Some(s.to_string()),
            // `equals_string`: what CloudFormation compares
            Py::Bool(b) => Some(if b { "true" } else { "false" }.to_string()),
            p @ (Py::Int(_) | Py::BigInt(_) | Py::Float(_)) => Some(p.repr()),
            _ => None,
        };
        out.push((name.to_string(), list.items().iter().filter_map(text).collect()));
    }
    out
}

/// The context's parameters (`context.Parameter`): a map with a string `Type`; list and SSM types keep their
/// allowed values as lists (never equal to a string) and are left out; an item that is not a string never matches
/// (`None`). `None` overall: an `AllowedValues` that is not a list.
fn context_allowed(template: &Node) -> Option<Vec<(String, Vec<Option<String>>)>> {
    let mut out: Vec<(String, Vec<Option<String>>)> = Vec::new();
    let Some(parameters) = template.get("Parameters").filter(|p| p.is_map()) else { return Some(out) };
    for (k, v) in parameters.entries() {
        let Py::Str(name) = py(k) else { continue };
        out.retain(|(n, _)| n.as_str() != name);
        let Some(Py::Str(t)) = v.get("Type").filter(|_| v.is_map()).map(py) else { continue };
        if t == "CommaDelimitedList" || t.starts_with("List<") || t.starts_with("AWS::SSM::Parameter::Value<") {
            continue;
        }
        let Some(list) = v.get("AllowedValues") else { continue };
        // cfn-lint 1.63 `_allowed_values_by_ref` reads list `AllowedValues` only (1.61 raised on a scalar)
        if !list.is_seq() {
            continue;
        }
        out.push((name.to_string(), list.items().iter().map(|n| if let Py::Str(s) = py(n) { Some(s.to_string()) } else { None }).collect()));
        if list.items().is_empty() {
            out.pop();
        }
    }
    Some(out)
}

fn formula(v: &Node, template: &Node, atoms: &mut Vec<(String, String)>, depth: usize, allowed: bool) -> Option<F> {
    let e = v.entries();
    let [(f, args)] = e else { return None };
    let Py::Str(f) = py(f) else { return None };
    let sub = |n: &Node, atoms: &mut Vec<(String, String)>| formula(n, template, atoms, depth + 1, allowed);
    match (f.as_ref(), args.items()) {
        _ if depth > 20 => None,
        ("Condition", _) => {
            let Py::Str(name) = py(args) else { return None };
            formula(last(template.get("Conditions")?, &name)?, template, atoms, depth + 1, allowed)
        }
        ("Fn::Not", [x]) if args.is_seq() => Some(F::Not(Box::new(sub(x, atoms)?))),
        ("Fn::And" | "Fn::Or", xs) if args.is_seq() && (2..=10).contains(&xs.len()) => {
            let fs = xs.iter().map(|x| sub(x, atoms)).collect::<Option<Vec<F>>>()?;
            Some(if f == "Fn::And" { F::And(fs) } else { F::Or(fs) })
        }
        ("Fn::Equals", [a, b]) if args.is_seq() => {
            let reference = |n: &Node| -> Option<String> {
                let e = n.entries();
                let [(k, v)] = e else { return None };
                let (Py::Str(k), Py::Str(r)) = (py(k), py(v)) else { return None };
                let parameter = template.get("Parameters").and_then(|p| last(p, &r));
                let ok = match parameter {
                    Some(d) => d.is_map() && (allowed || d.get("AllowedValues").is_none()),
                    // a name that is no parameter is still an `EqualParameter` (only the `Ref` key is read): a free
                    // symbol like a parameter without `AllowedValues` (rut 13/14-W1030)
                    None => true,
                };
                (k == "Ref" && ok).then(|| r.to_string())
            };
            // `Equal` of a string and a `Fn::FindInMap`: a free symbol named by the hash of the sorted pair (no NAND)
            let scalar = |p: &Py| matches!(p, Py::Str(_) | Py::Int(_) | Py::Float(_) | Py::Bool(_));
            let find_in_map = |n: &Node| n.entries().len() == 1 && matches!(py(&n.entries()[0].0), Py::Str(k) if k == "Fn::FindInMap");
            let (r, s) = match (reference(a), reference(b), py(a), py(b)) {
                (Some(r), None, _, Py::Str(s)) | (None, Some(r), Py::Str(s), _) => (r, s.to_string()),
                // two literals (`is_static` is never read by the context's solver): a free symbol too
                (None, None, x, y) if (find_in_map(a) || find_in_map(b)) && (matches!(x, Py::Str(_)) || matches!(y, Py::Str(_))) || scalar(&x) && scalar(&y) => {
                    let mut pair = [py(a).repr(), py(b).repr()];
                    pair.sort();
                    (format!("\u{0}{}\u{0}{}", pair[0], pair[1]), String::new())
                }
                _ => return None,
            };
            let i = atoms.iter().position(|x| x.0 == r && x.1 == s).unwrap_or_else(|| {
                atoms.push((r, s));
                atoms.len() - 1
            });
            Some(F::Atom(i))
        }
        _ => None,
    }
}

type Solver = (Vec<(String, F)>, Vec<(String, String)>, Vec<(String, String)>);

/// Every pair of a `Ref` and a string side by side in a two-item list under `n` (a superset of its Equals).
fn ref_pairs(n: &Node, out: &mut Vec<(String, String)>) {
    if let [a, b] = n.items() {
        for (x, y) in [(a, b), (b, a)] {
            if let ([(k, r)], Py::Str(s)) = (x.entries(), py(y))
                && let (Py::Str(k), Py::Str(r)) = (py(k), py(r))
                && k == "Ref"
            {
                out.push((r.to_string(), s.to_string()));
            }
        }
    }
    n.items().iter().for_each(|v| ref_pairs(v, out));
    n.entries().iter().for_each(|(_, v)| ref_pairs(v, out));
}

fn formulas(template: &Node, allowed: bool) -> Solver {
    let (mut out, mut atoms, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
    let Some(conditions) = template.get("Conditions").filter(|c| c.is_map() && !crate::conditions::rules_built(template)) else { return (out, atoms, unknown) };
    if template.get("Parameters").is_some_and(|p| !p.is_map()) {
        return (out, atoms, unknown);
    }
    for (k, _) in conditions.entries() {
        let Py::Str(name) = py(k) else { continue };
        out.retain(|(n, _): &(String, F)| n.as_str() != name);
        let v = last(conditions, &name);
        match v.and_then(|v| formula(v, template, &mut atoms, 0, allowed)) {
            Some(f) => out.push((name.to_string(), f)),
            None => v.into_iter().for_each(|v| ref_pairs(v, &mut unknown)),
        }
    }
    (out, atoms, unknown)
}

/// cfn-lint's `_build_conditions` for the conditions used directly in a value: every assignment in
/// `itertools.product([True, False])` order that the solver finds satisfiable. Only where no condition is pinned
/// (a resource without `Condition`, outside any `Fn::If`), and for conditions whose formulas are ported.
pub fn scenarios(names: &[&str], ctx: &Ctx) -> Option<Vec<u32>> {
    let Some(Seg::Key((_, resource))) = ctx.path.get(1) else { return None };
    if !resource.is_map() || resource.get("Condition").is_some() || ctx.path.iter().any(|p| p.is("Fn::If")) || names.is_empty() || names.len() > 6 {
        return None;
    }
    let known = conditions()?;
    let (plain, atoms) = FACTS.with(|f| f.borrow().plain.clone());
    if atoms > 16 || !names.iter().all(|n| known.iter().any(|k| k == n) && plain.iter().any(|p| p == n)) {
        return None;
    }
    let n = names.len();
    let mut out: Vec<u32> = Vec::new();
    for idx in 0..1u32 << n {
        let bits = (0..n).fold(0u32, |bits, i| bits | (u32::from(idx >> (n - 1 - i) & 1 == 0) << i));
        let pins: Vec<(String, bool)> = (0..n).map(|i| (names[i].to_string(), bits >> i & 1 == 1)).collect();
        if satisfiable(&pins)? {
            out.push(bits);
        }
    }
    Some(out)
}

/// The conditions the context pins where `ctx` is (as W1028 reads them): the resource's `Condition` for `Properties`,
/// the output's for `Value`, then each enclosing `Fn::If` branch; a pin that would be unsatisfiable is not taken
/// (cfn-lint falls back to the unpinned context). None where unsure.
pub fn context_pins(ctx: &Ctx, known: &[String]) -> Option<crate::schema::Pins> {
    // (those of a scenario come first, then the branches taken below it)
    let (from, mut pins) = ctx.assumed.as_deref().map_or((0, crate::schema::Pins::default()), |(n, p)| (n.saturating_sub(1), p.clone()));
    let mut pin = |c: &str, v: bool| -> Option<()> {
        if known.iter().any(|n| n == c) && !pins.all.iter().any(|p| p.0 == c) {
            let mut next = pins.all.clone();
            next.push((c.to_string(), v));
            if satisfiable(&next)? {
                pins.all = next;
                pins.hard.push((c.to_string(), v));
            }
        }
        Some(())
    };
    if let (Some(Seg::Key(sec)), Some(Seg::Key(src)), Some(Seg::Key(third)), None) = (ctx.path.first(), ctx.path.get(1), ctx.path.get(2), &ctx.assumed) {
        let at = |n: &Node, s: &str| matches!(py(n), Py::Str(x) if x == s);
        let cond = crate::graph::child(&src.1, "Condition");
        if (at(&sec.0, "Resources") && at(&third.0, "Properties") || at(&sec.0, "Outputs") && at(&third.0, "Value"))
            && let Some(Py::Str(c)) = cond.map(py)
        {
            pin(&c, true)?;
        }
    }
    for w in ctx.path.get(from..).unwrap_or_default().windows(2) {
        if let [Seg::Key(e), Seg::Index(j @ (1 | 2))] = w
            && matches!(py(&e.0), Py::Str(k) if k == "Fn::If")
            && let Some(Py::Str(c)) = e.1.items().first().map(py)
        {
            pin(&c, *j == 1)?;
        }
    }
    Some(pins)
}

/// `ctx` inside the scenario that gives `set` its values (`None` pins where the solver is not ported: unchanged).
pub fn assume<'t, 'a>(ctx: &Ctx<'t>, set: impl Iterator<Item = (&'a str, bool)>) -> Ctx<'t> {
    let pins = conditions().and_then(|known| context_pins(ctx, &known)).map(|mut pins| {
        for (c, v) in set {
            if !pins.all.iter().any(|p| p.0 == c) {
                pins.all.push((c.to_string(), v));
            }
        }
        std::rc::Rc::new((ctx.path.len(), pins))
    });
    Ctx { assumed: pins, ..ctx.clone() }
}

/// cfn-lint's `Conditions.evolve_from_instance` for the conditions used directly in a value (`names`, in order):
/// each assignment of `itertools.product([True, False])` that `evolve(assumed=True)` accepts, as (bits, mask): bit i
/// set = `names[i]` true, mask = the names the scenario pins (those of the template; `evolve` skips other names, so
/// their `Fn::If` stays as written). Repeats are left out. None where the solver is not ported or the 128-scenario
/// cap would cut the list (cfn-lint's order of a `set` decides then).
pub fn context_scenarios(names: &[&str], ctx: &Ctx) -> Option<Vec<(u32, u32)>> {
    let n = names.len();
    if n == 0 || n > 7 {
        return None;
    }
    let known = conditions()?;
    let pins = context_pins(ctx, &known)?.all;
    let mask = (0..n).filter(|&i| known.iter().any(|k| k == names[i])).fold(0u32, |m, i| m | 1 << i);
    let mut out: Vec<(u32, u32)> = Vec::new();
    for idx in 0..1u32 << n {
        let bits = (0..n).fold(0u32, |b, i| b | (u32::from(idx >> (n - 1 - i) & 1 == 0) << i)) & mask;
        let set: Vec<(String, bool)> = (0..n).filter(|i| mask >> i & 1 == 1).map(|i| (names[i].to_string(), bits >> i & 1 == 1)).collect();
        if set.iter().any(|(c, v)| pins.iter().any(|p| &p.0 == c && p.1 != *v)) {
            continue;
        }
        let new: Vec<(String, bool)> = set.into_iter().filter(|s| !pins.contains(s)).collect();
        if !new.is_empty() && !satisfiable(&[pins.as_slice(), new.as_slice()].concat())? {
            continue;
        }
        if !out.contains(&(bits, mask)) {
            out.push((bits, mask));
        }
    }
    Some(out)
}

/// cfn-lint's `Conditions.check_implies` (W1001, W1028): whether `target` holds whenever every condition of `scenario`
/// has its value. None where a formula is not ported or the template has a literal pair (`is_static` is a constant
/// in that solver: two literals compare as `str()`, a `Fn::FindInMap` is the parameter its Equals share).
pub fn implies(scenario: &[(String, bool)], target: &str) -> Option<bool> {
    crate::conditions::implies(scenario, target)
}

/// The context's solver (`context.conditions._is_satisfiable`, W1028): whether the pins can hold together. None where a
/// formula is not ported.
pub fn satisfiable(pins: &[(String, bool)]) -> Option<bool> {
    // a name that is no condition of the template is never solved for (`evolve` skips it), so a template whose
    // conditions can never hold together (one that negates itself) does not make it unsatisfiable
    if conditions().is_some_and(|known| pins.iter().all(|p| !known.contains(&p.0))) {
        return Some(true);
    }
    crate::conditions::context_sat(pins)
}

/// `Conditions.satisfiable(status, ref_values)` of a resolved value for one pinned condition whose Equals all compare
/// `Ref AWS::Region`, `AWS::Partition` or `AWS::URLSuffix` with a string: whether the condition takes
/// `value` in `region`. None where another `Ref` or a literal pair takes part (left to the caller).
pub fn region_pin(name: &str, value: bool, region: &str) -> Option<bool> {
    fn eval(f: &F, atoms: &[(String, String)], region: &str) -> Option<bool> {
        Some(match f {
            F::Atom(i) => {
                let (r, v) = &atoms[*i];
                let (partition, suffix) = crate::resolve::partition(region);
                match r.as_str() {
                    "AWS::Region" => v == region,
                    "AWS::Partition" => v == partition,
                    "AWS::URLSuffix" => v == suffix,
                    _ => return None,
                }
            }
            F::Not(x) => !eval(x, atoms, region)?,
            F::And(xs) => xs.iter().map(|x| eval(x, atoms, region)).collect::<Option<Vec<bool>>>()?.into_iter().all(|b| b),
            F::Or(xs) => xs.iter().map(|x| eval(x, atoms, region)).collect::<Option<Vec<bool>>>()?.into_iter().any(|b| b),
        })
    }
    FACTS.with(|f| {
        let f = f.borrow();
        let formula = &f.iformulas.iter().find(|(m, _)| m == name)?.1;
        eval(formula, &f.iatoms, region).map(|b| b == value)
    })
}

/// The `Ref` names a condition's Equals compare (through nested `Condition`s), for `Conditions.satisfiable` of a
/// resolved value (W1030). None where the condition is not ported or an Equals holds something other than a `Ref`
/// (cfn-lint raises `UnknownSatisfisfaction` there and yields nothing).
pub fn condition_refs(name: &str) -> Option<Vec<String>> {
    fn walk(f: &F, out: &mut Vec<usize>) {
        match f {
            F::Atom(i) => out.push(*i),
            F::Not(x) => walk(x, out),
            F::And(xs) | F::Or(xs) => xs.iter().for_each(|x| walk(x, out)),
        }
    }
    FACTS.with(|f| {
        let f = f.borrow();
        let mut atoms = Vec::new();
        walk(&f.iformulas.iter().find(|(m, _)| m == name)?.1, &mut atoms);
        atoms.iter().filter_map(|&i| {
            let r = &f.iatoms[i].0;
            match r.strip_prefix('\0') {
                None => Some(Some(r.clone())),
                Some(pair) if pair.contains('{') => Some(None),
                Some(_) => None,
            }
        }).collect()
    })
}

/// The template's condition names, for `Fn::If` (see `Facts::conditions`).
pub fn conditions() -> Option<Vec<String>> {
    FACTS.with(|f| f.borrow().conditions.clone())
}

fn facts() -> Facts {
    FACTS.with(|f| f.borrow().clone())
}

/// cfn-lint's runner drops a match at `Resources/<name>/...` when a resource of that name lists the rule id in its
/// `Metadata: cfn-lint: config: ignore_checks` (`get_directives`), unless a template `mandatory_checks` prefix keeps it.
/// Applied to this module's rules (the others have their own filters).
pub fn suppressed(_template: &Node, rule: &str, path: &[Seg]) -> bool {
    (UNPROVEN.contains(&rule) || PROVEN.contains(&rule)) && ignored_by_resource(rule, path)
}

/// cfn-lint's runner drops a match at `Resources/<name>/...` when a resource of that name lists the rule id in its
/// `Metadata: cfn-lint: config: ignore_checks`, unless a template `mandatory_checks` prefix keeps it (the lists are
/// read by [`prepare`]). Shared by the modules whose rules are filtered this way.
pub fn ignored_by_resource(rule: &str, path: &[Seg]) -> bool {
    let (Some(Seg::Key(first)), Some(Seg::Key(second))) = (path.first(), path.get(1)) else { return false };
    if str_of(&first.0).as_deref() != Some("Resources") {
        return false;
    }
    IGNORES.with(|i| {
        let (mandatory, ignores) = &*i.borrow();
        if ignores.is_empty() || mandatory.iter().any(|p| rule.starts_with(p.as_str())) {
            return false;
        }
        let name = py(&second.0);
        ignores.iter().any(|(k, l)| crate::schema::py_eq(&py(k), &name) && l.iter().any(|x| x == rule))
    })
}

/// `BaseJsonSchema._clean_error` with a rule's `rule_set`.
fn clean<'t>(mut e: VError<'t>, id: &'static str, rule_set: &[(&str, &'static str)]) -> VError<'t> {
    if e.rule.is_none() {
        e.rule = match e.keyword.as_deref().filter(|k| !k.is_empty()) {
            Some(k) => rule_set.iter().find(|(x, _)| *x == k).map(|(_, r)| *r).or((!k.starts_with("fn") && k != "ref").then_some(id)),
            None => Some(id),
        };
    }
    e.context = e.context.into_iter().map(|c| clean(c, id, rule_set)).collect();
    e
}

fn json(text: &'static str, cell: &'static OnceLock<Json>) -> &'static Json {
    cell.get_or_init(|| parse_json(text).expect("embedded schema"))
}

/// The value a relative error path points at (cfn-lint's `err.instance` for a keyword one level up).
fn walk<'t>(mut n: &'t Node, path: &[Seg<'t>]) -> Option<&'t Node> {
    for s in path {
        n = match s {
            Seg::Key(entry) => &entry.1,
            Seg::Index(i) => n.items().get(*i)?,
        };
    }
    Some(n)
}

/// E3001: `Resources` against `other/resources/configuration.json`, with cfn-lint's swapped validators.
fn e3001<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    static S: OnceLock<Json> = OnceLock::new();
    let schema = json(include_str!("../data/schemas/other/resources/configuration.json"), &S);
    let c = Ctx { swaps: ctx.swaps | SWAP_RESOURCES, ..ctx.clone() };
    let rule_set = [("maxProperties", "E3010"), ("propertyNames", "E3011")];
    let mut out = Vec::new();
    for e in Validator::new(schema, &crate::rules_schema::Registry).iter_errors(inst, schema, &c) {
        if e.unknown {
            continue;
        }
        let mut e = clean(e, "E3001", &rule_set);
        // W3001: an unknown attribute of a SAM resource, which the SAM transform drops
        if e.keyword.as_deref() == Some("additionalProperties") && e.path.len() >= 2 {
            let path: Vec<Seg> = e.path.iter().copied().collect();
            let at = walk(inst.node, &path[..path.len() - 1]);
            let sam = at.filter(|n| n.is_map()).and_then(|n| n.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == "Type"))).is_some_and(|(_, t)| matches!(py(t), Py::Str(s) if s.starts_with("AWS::Serverless::")));
            if sam {
                e.message = e.message.replace("Additional properties are not allowed", "Additional resource properties are ignored by the SAM transform");
                e.rule = Some("W3001");
            }
        }
        out.push(e);
    }
    out
}

/// Python's type name of a value that is not a mapping (cfn-lint's loader makes `str_node` and `list_node`).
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

/// `instance.get(key)` on a mapping: the entry whose key is the string `key`.
fn get<'t>(n: &'t Node, key: &str) -> Option<&'t (Node, Node)> {
    n.entries().iter().rev().find(|(k, _)| matches!(py(k), Py::Str(s) if s == key))
}

fn str_of(n: &Node) -> Option<String> {
    match py(n) {
        Py::Str(s) => Some(s.into_owned()),
        _ => None,
    }
}

/// E3006: the resource type exists in the region.
fn e3006<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    let Some(entry) = get(inst.node, "Type") else { return Vec::new() };
    let Some(t) = str_of(&entry.1) else { return Vec::new() };
    // `build_scenerios_on_region`: [True, False] for a name that is no condition (reported, rut 15-E3006) and for a
    // condition that reads neither `AWS::Region` nor `AWS::Partition`; one on those alone is decided for the region
    // (`region_pin`); anything else is left silent
    let cond = get(inst.node, "Condition").and_then(|(_, c)| str_of(c)).filter(|c| conditions().is_none_or(|k| k.contains(c)));
    let cond = cond.filter(|c| facts().region_conditions && condition_refs(c).is_none_or(|refs| refs.iter().any(|r| r == "AWS::Region" || r == "AWS::Partition")));
    if t.starts_with("Custom::") || t.ends_with("::MODULE") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for region in facts().regions.unwrap_or_default() {
        if let Some(c) = &cond && region_pin(c, true, &region) != Some(true) {
            continue;
        }
        if !crate::providers::has_type_now(&region, &t) {
            let mut e = VError::new(format!("Resource type {} does not exist in {}", crate::load::py_repr(&t), crate::load::py_repr(&region)));
            e.path.push_back(Seg::Key(entry));
            e.rule = Some("E3006");
            out.push(e);
        }
    }
    out
}

const E3002_RULE_SET: [(&str, &str); 27] = [
    ("additionalProperties", "E3002"),
    ("anyOf", "E3017"),
    ("properties", "E3002"),
    ("dependentExcluded", "E3020"),
    ("dependentRequired", "E3021"),
    ("required", "E3003"),
    ("requiredOr", "E3058"),
    ("requiredXor", "E3014"),
    ("enum", "E3030"),
    ("enumCaseInsensitive", "E3030"),
    ("type", "E3012"),
    ("minLength", "E3033"),
    ("maxLength", "E3033"),
    ("uniqueItems", "E3037"),
    ("maximum", "E3034"),
    ("minimum", "E3034"),
    ("exclusiveMaximum", "E3034"),
    ("exclusiveMinimum", "E3034"),
    ("maxItems", "E3032"),
    ("maxUniqueItems", "E3065"),
    ("minItems", "E3032"),
    ("pattern", "E3031"),
    ("prefixItems", "E3008"),
    ("oneOf", "E3018"),
    ("cfnLint", "E1101"),
    ("tagging", "E3024"),
    ("lifecycle", "E3710"),
];

/// A `Properties` key for a resource that has none (cfn-lint validates `{}`, and points at the resource).
fn absent() -> &'static (Node, Node) {
    static A: OnceLock<(Node, Node)> = OnceLock::new();
    A.get_or_init(|| {
        let at = Pos { line: 0, col: 0 };
        let node = |kind| Node { kind, start: at, end: at };
        (node(Kind::Scalar { value: "Properties".into(), plain: true }), node(Kind::Map(Vec::new())))
    })
}

/// E3002: `Properties` against the type's provider schema.
fn e3002<'t>(inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>> {
    if !inst.node.is_map() {
        return Vec::new();
    }
    // cfn-lint 1.63: a resource whose own condition can never be true is skipped (`conditions.evolve` raises
    // `Unsatisfiable`; CloudFormation never evaluates its properties). 1.61 validated it without the pin.
    if let Some(Py::Str(c)) = get(inst.node, "Condition").map(|(_, v)| py(v))
        && satisfiable(&[(c.into_owned(), true)]) == Some(false)
    {
        return Vec::new();
    }
    let Some(t) = get(inst.node, "Type").and_then(|(_, v)| str_of(v)) else { return Vec::new() };
    let entry: &'t (Node, Node) = get(inst.node, "Properties").unwrap_or(absent());
    let properties = &entry.1;
    let type_error = |path: Vec<Seg<'t>>| {
        let mut e = VError::new(format!("{} is not of type object", py(properties).repr()));
        e.path = path.into();
        e.keyword = Some("type".into());
        e.rule = Some("E3012");
        vec![e]
    };
    if !properties.is_map() {
        return type_error(vec![Seg::Key(entry)]);
    }
    if is_novalue(properties) {
        return type_error(vec![Seg::Key(entry), Seg::Key(&properties.entries()[0])]);
    }
    // one schema per type in every region (the pack has one hash per type), so the first region that has it
    if crate::providers::module_unlisted(&t) {
        return Vec::new();
    }
    let Some(schema) = facts().regions.unwrap_or_default().iter().find_map(|r| crate::providers::schema_now(r, &t)) else { return Vec::new() };
    let t_name = t.clone();
    let mut path = ctx.path.clone();
    path.push(Seg::Key(entry));
    let c = Ctx {
        path,
        cfn_path: vec!["Resources".into(), t.into(), "Properties".into()],
        functions: FUNCTIONS.to_vec(),
        strict_types: crate::providers::rule_flag("E3012", "strict"), // `configure_rules` E3012 strict
        add_cfn_lint_keyword: true,
        swaps: ctx.swaps | SWAP_PROPERTIES,
        ..ctx.clone()
    };
    crate::fn_schema::in_resource(&t_name, || Validator::new(schema, &crate::rules_schema::Registry).iter_errors(Inst::of(properties), schema, &c))
        .into_iter()
        .map(|mut e| {
            e.path.push_front(Seg::Key(entry));
            clean(e, "E3002", &E3002_RULE_SET)
        })
        .collect()
}

/// The rules registered for a `cfnLint` keyword, in cfn-lint's order (`None`: no rule of this module there).
pub fn cfn_lint<'t>(keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Option<Vec<VError<'t>>> {
    if facts().off {
        return None;
    }
    match keyword {
        "Resources" => Some(e3001(inst, ctx)),
        "Resources/*" => {
            if !inst.node.is_map() {
                // ResourceType calls `instance.get` first: Python raises, and the keyword stops there
                let mut e = VError::new(format!("Exception {} raised while validating 'cfnLint'", crate::load::py_repr(&format!("'{}' object has no attribute 'get'", type_name(inst.node)))));
                e.keyword = Some("cfnLint".into());
                return Some(vec![e]);
            }
            let mut out = e3006(inst);
            out.extend(e3002(inst, ctx));
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! `tests/resources/expected.txt` is cfn-lint 1.61.0's output for these rules on the same files.
    use super::PROVEN;

    #[test]
    fn resource_templates_match_cfn_lint() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/resources");
        let expected = std::fs::read_to_string(dir.join("expected.txt")).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.ends_with(".yaml")).collect();
        names.sort();
        let mut got = Vec::new();
        for name in &names {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            let t = crate::load::load(&text).ok().flatten().unwrap();
            for f in crate::rules::run(&t).iter().filter(|f| PROVEN.contains(&f.rule)) {
                got.push(format!("{name}:{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message));
            }
        }
        got.sort();
        let want: Vec<&str> = expected.lines().collect();
        let extra: Vec<&String> = got.iter().filter(|g| !want.contains(&g.as_str())).collect();
        let missed: Vec<&str> = want.iter().copied().filter(|w| !got.iter().any(|g| g == w)).collect();
        assert!(extra.is_empty(), "extra: {extra:#?}");
        assert!(missed.is_empty(), "missed: {missed:#?}");
    }

    #[test]
    fn allowed_values_in_both_solvers() {
        use super::{condition_refs, implies, prepare, satisfiable};
        let t = crate::load::load(
            "Parameters:\n  N: {Type: String, AllowedValues: ['2', '3']}\n  Q: {Type: String, AllowedValues: ['true', -1]}\n  R: {Type: String}\nConditions:\n  Two: !Equals [!Ref N, '2']\n  Three: !Equals [!Ref N, '3']\n  Five: !Equals [!Ref N, '5']\n  Dlq: !Equals [!Ref Q, 'true']\n  Peer: !Not [!Equals [!Ref R, '']]\n",
        )
        .ok()
        .flatten()
        .unwrap();
        prepare(&t);
        let s = |v: &[(&str, bool)]| v.iter().map(|(n, b)| (n.to_string(), *b)).collect::<Vec<_>>();
        // `_build_cnf`: the Equals take every allowed value, so one holds; '5' is outside the list (False)
        assert_eq!(implies(&s(&[("Two", false)]), "Three"), Some(true));
        assert_eq!(implies(&s(&[]), "Five"), Some(false));
        // context solver (cfn-lint 1.63 `_add_value_constraints`): N takes one of its AllowedValues, so Two or Three
        // holds; a parameter with a non-string item (-1) gets no such constraint
        assert_eq!(satisfiable(&s(&[("Two", false), ("Three", false), ("Five", false)])), Some(false));
        assert_eq!(satisfiable(&s(&[("Two", false), ("Three", false)])), Some(false));
        assert_eq!(satisfiable(&s(&[("Two", true), ("Five", true)])), Some(false));
        assert_eq!(satisfiable(&s(&[("Dlq", false)])), Some(true));
        assert_eq!(condition_refs("Peer"), Some(vec!["R".to_string()]));
    }
}
