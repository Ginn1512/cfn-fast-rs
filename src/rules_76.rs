//! Rules with no case among cfn-lint's own fixtures (branch 76): E2530 (SnapStart runtime and regions), E1002/I1002 (the
//! template file size). E0003, E0100, E0200, E2900 come from the command line (cli.rs, rules_params.rs) and I3037 from the
//! `uniqueItems` keyword (schema.rs); they are listed here once their cases match cfn-lint 1.61.0 (tests/cases_76).
use crate::load::Node;
use crate::rules::{Finding, PathSeg};

pub const PROVEN: [&str; 8] = ["E2530", "E1002", "I1002", "I3037", "E0003", "E0100", "E0200", "E2900"];

/// `rules/resources/lmbd/SnapStartSupported.py`: the regions with SnapStart.
const SNAP_REGIONS: [&str; 32] = [
    "us-east-2", "us-east-1", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5",
    "ap-southeast-7", "ap-south-1", "ap-south-2", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
    "ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-south-1", "eu-south-2", "eu-west-3",
    "eu-north-1", "me-south-1", "me-central-1", "il-central-1", "mx-central-1", "sa-east-1",
];

/// Template body limit (`LIMITS["template"]["body"]`) and the approaching threshold (`LIMITS["threshold"]`).
const BODY: u64 = 1_000_000;

pub fn run(template: &Node, t: &Node, file: Option<&str>, out: &mut Vec<Finding>) {
    size(file, out);
    e2530(template, t, out);
}

/// E1002/I1002: `os.stat(cfn.filename).st_size` of a template read from a file (not standard input), at `["Template"]`.
fn size(file: Option<&str>, out: &mut Vec<Finding>) {
    let Some(len) = file.and_then(|f| std::fs::metadata(f).ok()).filter(|m| m.is_file()).map(|m| m.len()) else { return };
    let (rule, message) = if len > BODY {
        ("E1002", format!("The template file size ({len} bytes) exceeds the limit ({BODY} bytes)"))
    } else if 0.9 * (BODY as f64) < (len as f64) {
        ("I1002", format!("The template file size ({len} bytes) is approaching the limit ({BODY} bytes)"))
    } else {
        return;
    };
    let at = crate::load::Pos { line: 1, col: 1 };
    out.push(Finding { path: Some(vec![PathSeg::Key("Template".into())]), parent: None, rule, message, start: at, end: crate::load::Pos { line: 1, col: 2 } });
}

/// A condition or a removed value inside: cfn-lint splits the object into scenarios (not ported, so left silent).
fn conditional(n: &Node) -> bool {
    n.entries().iter().any(|(k, v)| matches!(k.as_str(), Some("Fn::If")) || (k.as_str() == Some("Ref") && v.as_str() == Some("AWS::NoValue")) || conditional(v))
        || n.items().iter().any(conditional)
}

/// `_is_runtime_valid` of SnapStartSupported.py.
fn runtime_valid(r: &str) -> bool {
    if !["python", "java", "dotnet"].iter().any(|p| r.starts_with(p)) || r.starts_with("dotnetcore") {
        return false;
    }
    !["dotnet5.0", "dotnet6", "dotnet7", "java8.al2", "java8", "python3.10", "python3.11", "python3.7", "python3.8", "python3.9"].contains(&r)
}

/// Where E2530 raises: it runs inside the `cfnLint` keyword of `Resources/AWS::Lambda::Function/Properties`, and
/// `get_object_without_conditions(instance, ["Runtime", "SnapStart"])` hands back anything but a mapping as it is (a
/// list as a `list_node`), so `props.get` fails on it; a truthy `SnapStart` that is no mapping fails at
/// `snap_start.get` (its lists deep-copied into plain `list`s, `Fn::If` branches true first). The class Python names
/// in the message; `resolved` for a value a function resolved to (a plain `str`). Rut 11-W1030, tests lam/lam2.
pub fn e2530_raises(inst: crate::schema::Inst, resolved: bool) -> Option<&'static str> {
    use crate::schema::Py;
    if !inst.is_map() {
        return Some(match inst.py() {
            Py::Str(_) if resolved => "str",
            Py::List(_) => "list_node",
            _ => crate::rules_solo::type_name(inst.node),
        });
    }
    // the scenarios of the conditions in `Runtime` and `SnapStart` (src/rules_e3019.rs), unless not followed there
    let key = |k: &str| Node { kind: crate::load::Kind::Scalar { value: k.to_string(), plain: false }, start: inst.node.start, end: inst.node.end };
    let pairs = ["Runtime", "SnapStart"].iter().filter_map(|k| inst.node.get(k).map(|v| (key(k), v.clone()))).collect();
    let o = Node { kind: crate::load::Kind::Map(pairs), start: inst.node.start, end: inst.node.end };
    let objects = crate::rules_e3019::objects_of(&crate::resolve::conditions_root()?, &o)?;
    objects.iter().filter_map(|obj| obj.get("SnapStart")).find(|s| !s.is_map() && crate::rules_misc::truthy(s))
        .map(|s| if s.is_seq() { "list" } else { crate::rules_solo::type_name(s) })
}

/// E2530 on `Resources/AWS::Lambda::Function/Properties`; `validator.context.regions` is `-r` (or the configuration file),
/// else us-east-1; a template naming its own regions in `Metadata` is left out, so are SAM templates (their positions).
fn e2530(template: &Node, t: &Node, out: &mut Vec<Finding>) {
    let sam = template.get("Transform").is_some_and(|x| x.items().iter().chain(Some(x)).any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")));
    let own = template.get("Metadata").and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).is_some_and(|c| c.get("regions").is_some());
    let cli = crate::providers::cli_regions();
    if sam || (cli.is_empty() && own) {
        return;
    }
    let regions = if cli.is_empty() { vec!["us-east-1".to_string()] } else { cli };
    let Some(resources) = t.get("Resources").filter(|r| r.is_map()) else { return };
    for (name, res) in resources.entries() {
        let Some(id) = name.as_str() else { continue };
        if !resources.get(id).is_some_and(|last| std::ptr::eq(last, res)) || res.get("Type").and_then(Node::as_str) != Some("AWS::Lambda::Function") {
            continue;
        }
        let Some(props) = res.get("Properties").filter(|p| p.is_map()) else { continue };
        if props.entries().iter().any(|(k, _)| k.as_str().is_none_or(|k| k.starts_with("Fn::"))) {
            continue;
        }
        let runtime = props.get("Runtime");
        let Some(snap) = props.get("SnapStart") else { continue };
        if runtime.is_some_and(conditional) || conditional(snap) || !snap.is_map() || snap.entries().is_empty() {
            continue;
        }
        let Some((key, _)) = snap.entry("ApplyOn").filter(|(_, v)| v.as_str() == Some("PublishedVersions")) else { continue };
        let path = vec![PathSeg::Key("Resources".into()), PathSeg::Key(id.into()), PathSeg::Key("Properties".into()), PathSeg::Key("SnapStart".into()), PathSeg::Key("ApplyOn".into())];
        let push = |message: String, out: &mut Vec<Finding>| out.push(Finding { path: Some(path.clone()), parent: None, rule: "E2530", message, start: key.start, end: key.end });
        let missing: Vec<String> = regions.iter().filter(|r| !SNAP_REGIONS.contains(&r.as_str())).map(|r| crate::load::py_repr(r)).collect();
        if !missing.is_empty() {
            push(format!("'SnapStart' enabled functions are not supported in [{}]", missing.join(", ")), out);
        }
        if let Some(r) = runtime.and_then(Node::as_str).filter(|r| !runtime_valid(r)) {
            push(format!("{} is not supported for 'SnapStart' enabled functions", crate::load::py_repr(r)), out);
        }
    }
}
