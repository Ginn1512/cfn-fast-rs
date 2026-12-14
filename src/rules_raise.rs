//! E0002 lines for rules whose own findings are not ported (or not proven) but whose raise is a plain function of the
//! template. cfn-lint reports "Unknown exception while processing rule X" and drops every match of X; the matches
//! of the same rules stay silent here, so the E0002 line is the whole output of that rule.
//! Probes: snip28.
use crate::graph::{kstr, sval};
use crate::load::{Kind, Node};
use crate::rules::Finding;
use crate::rules_solo::{raised, type_name};

/// E1029 starts with `cfn.get_valid_refs()`: `.items()` on a `Parameters` or `Resources` section that is not a
/// mapping but not empty, then `.get("Type")` on each resource, which raises for the first one that is not a mapping.
pub fn e1029(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let truthy = crate::rules_misc::truthy;
    if let Some(p) = t.get("Parameters").filter(|p| truthy(p) && !p.is_map()) {
        out.push(raised("E1029", format!("'{}' object has no attribute 'items'", type_name(p))));
        return Some(());
    }
    let r = t.get("Resources").filter(|r| truthy(r))?;
    if !r.is_map() {
        out.push(raised("E1029", format!("'{}' object has no attribute 'items'", type_name(r))));
    } else if let Some((_, v)) = r.entries().iter().find(|(_, v)| !v.is_map()) {
        out.push(raised("E1029", format!("'{}' object has no attribute 'get'", type_name(v))));
    }
    Some(())
}

/// cfn-lint's `search_deep_keys`: `(path, value)` of every mapping entry called `key`.
fn search<'a>(n: &'a Node, key: &str, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, &'a Node)>) {
    for (k, v) in n.entries() {
        path.push(match &k.kind {
            Kind::Scalar { value, .. } => value.clone(),
            _ => String::new(),
        });
        if k.as_str() == Some(key) {
            out.push((path.clone(), v));
        }
        search(v, key, path, out);
        path.pop();
    }
    for (i, v) in n.items().iter().enumerate() {
        path.push(i.to_string());
        search(v, key, path, out);
        path.pop();
    }
}

/// The names `\${([a-zA-Z0-9.]*)}` in `s`.
fn variables(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        let after = &rest[i + 2..];
        let len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'.').count();
        if after[len..].starts_with('}') {
            out.push(&after[..len]);
            rest = &after[len + 1..];
        } else {
            rest = after;
        }
    }
    out
}

/// W1001 walks the graph edges and reads `nodes[destination]["type"]`. A resource that cfn-lint did not add as a node
/// (not a mapping, or a `Type` that is not a string) only exists as the bare end of an edge, so the read raises `KeyError`.
pub fn w1001(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    crate::graph::Graph::build(t)?;
    let resources = t.get("Resources").filter(|r| r.is_map())?;
    let untyped = |name: &str| {
        let Some(v) = crate::graph::child(resources, name) else { return false };
        crate::rules_misc::truthy(v) && (!v.is_map() || v.get("Type").is_some_and(|ty| sval(ty).is_none()))
    };
    let ours = |path: &[String]| matches!(path.first().map(String::as_str), Some("Resources" | "Parameters" | "Outputs")) && path.len() >= 2;
    let mut hit = false;
    let mut paths = Vec::new();
    search(t, "Ref", &mut Vec::new(), &mut paths);
    hit |= paths.iter().any(|(p, v)| ours(p) && sval(v).is_some_and(untyped));
    paths.clear();
    search(t, "Fn::GetAtt", &mut Vec::new(), &mut paths);
    hit |= paths.iter().any(|(p, v)| {
        ours(p)
            && if v.is_seq() {
                v.items().len() == 2 && sval(&v.items()[0]).is_some_and(untyped)
            } else {
                sval(v).is_some_and(|s| s.contains('.') && untyped(s.split('.').next().unwrap_or("")))
            }
    });
    paths.clear();
    search(t, "Fn::Sub", &mut Vec::new(), &mut paths);
    for (p, v) in &paths {
        if !ours(p) {
            continue;
        }
        let (text, vars) = match v.items() {
            [] if v.is_seq() => continue,
            [a, b] => (sval(a), Some(b)),
            [a, ..] => (sval(a), None),
            [] => (sval(v), None),
        };
        for name in variables(text.unwrap_or("")) {
            if let Some(vars) = vars {
                let held = match &vars.kind {
                    Kind::Map(m) => m.iter().any(|(k, _)| kstr(k) == Some(name)),
                    Kind::Seq(s) => s.iter().any(|x| sval(x) == Some(name)),
                    Kind::Scalar { .. } => sval(vars)?.contains(name),
                };
                if held {
                    continue;
                }
            }
            hit |= untyped(name.split('.').next().unwrap_or(""));
        }
    }
    if hit {
        out.push(raised("W1001", "'type'".to_string()));
    }
    Some(())
}

fn items_error(n: &Node) -> String {
    format!("'{}' object has no attribute 'items'", type_name(n))
}

/// W7001: `maptree[-1][0]` on an empty `Fn::FindInMap` list. cfn-lint 1.63 returns first on a `Mappings` that is not a
/// mapping (1.61 then raised on its `.items()`).
fn w7001_raise(pre: &Node, t: &Node) -> Option<String> {
    let m = t.get("Mappings").filter(|m| m.is_map() && crate::rules_misc::truthy(m))?;
    if m.is_map() && m.entries().len() == 1 && m.entries()[0].0.as_str() == Some("Fn::Transform") {
        return None;
    }
    let mut trees = Vec::new();
    pre.deep("Fn::FindInMap", &mut trees);
    for v in trees {
        if v.is_seq() {
            match v.items().first() {
                None => return Some("list index out of range".into()),
                Some(first) if first.is_map() => return None,
                _ => {}
            }
        }
    }
    None
}

/// W8001, in the order the original reads: an empty `Fn::If` list, `Outputs.items()`, `"Condition" in output`, `Conditions.items()`.
pub fn w8001_raise(pre: &Node, t: &Node) -> Option<String> {
    let c = t.get("Conditions").filter(|c| crate::rules_misc::truthy(c))?;
    let mut ifs = Vec::new();
    pre.deep("Fn::If", &mut ifs);
    if ifs.iter().any(|i| i.is_seq() && i.items().is_empty()) {
        return Some("list index out of range".into());
    }
    if let Some(o) = t.get("Outputs") {
        if !o.is_map() {
            return Some(items_error(o));
        }
        if let Some((_, v)) = o.entries().iter().find(|(_, v)| !v.is_map() && !v.is_seq() && v.as_str().is_none()) {
            return Some(format!("argument of type '{}' is not iterable", type_name(v)));
        }
    }
    (!c.is_map()).then(|| items_error(c))
}

/// E2015 on a parameter with a Default (list types too: each comma piece meets the same checks): an `AllowedPattern`
/// that is not a string, `AllowedValues` that cannot be iterated.
fn e2015_raise(t: &Node) -> Option<String> {
    let truthy = crate::rules_misc::truthy;
    for (_, p) in t.get("Parameters").filter(|p| p.is_map())?.entries() {
        if !p.is_map() || p.get("Type").and_then(Node::as_str).is_none() || p.get("Default").is_none_or(|d| matches!(crate::schema::py(d), crate::schema::Py::None)) {
            continue;
        }
        if let Some(pat) = p.get("AllowedPattern").filter(|x| truthy(x) && x.as_str().is_none()) {
            return Some(if pat.is_map() || pat.is_seq() { format!("unhashable type: '{}'", type_name(pat)) } else { "first argument must be a string or compiled pattern".into() });
        }
        if let Some(av) = p.get("AllowedValues").filter(|x| truthy(x) && x.as_str().is_none() && !x.is_map() && !x.is_seq()) {
            return Some(format!("'{}' object is not iterable", type_name(av)));
        }
    }
    None
}

/// Every raise of this module, the lines cfn-lint prints as E0002.
pub fn all(pre: &Node, t: &Node, out: &mut Vec<Finding>) {
    let _ = e1029(t, out);
    let _ = w1001(t, out);
    for (rule, what) in [("W7001", w7001_raise(pre, t)), ("W8001", w8001_raise(pre, t)), ("E2015", e2015_raise(t))] {
        out.extend(what.map(|w| raised(rule, w)));
    }
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's own (probes in snip28 and the mutation set).
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        super::all(&t, &t, &mut out);
        out.iter().map(|f| f.message.replace("Unknown exception while processing rule ", "")).collect()
    }

    const OK: &str = "Resources:\n  T:\n    Type: AWS::SNS::Topic\n";

    #[test]
    fn e1029_reads_resources_before_anything() {
        assert_eq!(lint("Resources:\n  A: 5\n"), ["E1029: \"'int' object has no attribute 'get'\""]);
        assert_eq!(lint("Resources: abc\n"), ["E1029: \"'str_node' object has no attribute 'items'\""]);
        assert_eq!(lint("Parameters: [a]\nResources:\n  A: 5\n"), ["E1029: \"'list_node' object has no attribute 'items'\""]);
        assert!(lint(OK).is_empty());
        assert!(lint("Resources: {}\nParameters: 0\n").is_empty());
    }

    #[test]
    fn w1001_needs_a_typeless_destination() {
        let y = "Resources:\n  A:\n    Type: AWS::SNS::Topic\n    Properties:\n      DisplayName: !Ref B\n  B:\n    Type: 5\n";
        assert_eq!(lint(y), ["W1001: \"'type'\""]);
        let y = "Resources:\n  A:\n    Type: AWS::SNS::Topic\n    DependsOn: B\n  B:\n    Type: 5\n";
        assert!(lint(y).is_empty());
    }

    #[test]
    fn w7001_w8001_e2015_raises() {
        assert_eq!(lint(&format!("Mappings:\n  M: {{a: {{b: c}}}}\n{OK}    Properties:\n      DisplayName: !FindInMap []\n")), ["W7001: 'list index out of range'"]);
        assert!(lint(&format!("Mappings: ami\n{OK}")).is_empty()); // cfn-lint 1.63: no raise on a scalar Mappings
        assert_eq!(lint(&format!("Conditions:\n  C: {{Fn::Equals: [a, b]}}\nOutputs:\n{OK}")), ["W8001: \"'NoneType' object has no attribute 'items'\""]);
        assert_eq!(lint(&format!("Conditions:\n  C: {{Fn::Equals: [a, b]}}\n{OK}    Properties:\n      DisplayName: !If []\n")), ["W8001: 'list index out of range'"]);
        assert_eq!(lint(&format!("Conditions: true\n{OK}")), ["W8001: \"'bool' object has no attribute 'items'\""]);
        let p = |a: &str| format!("Parameters:\n  P:\n    Type: String\n    Default: a\n    {a}\n{OK}");
        assert_eq!(lint(&p("AllowedPattern: 5")), ["E2015: 'first argument must be a string or compiled pattern'"]);
        assert_eq!(lint(&p("AllowedPattern: [a]")), ["E2015: \"unhashable type: 'list_node'\""]);
        assert_eq!(lint(&p("AllowedValues: 1.5")), ["E2015: \"'float' object is not iterable\""]);
        assert!(lint(&p("AllowedValues: null")).is_empty());
        // pc_74: list types raise the same way (each comma piece meets AllowedPattern; pc-204 lo/003762, cfn-lint 1.61.0)
        let l = format!("Parameters:\n  P:\n    Type: CommaDelimitedList\n    Default: '1,2'\n    AllowedPattern: {{a: b}}\n{OK}");
        assert_eq!(lint(&l), ["E2015: \"unhashable type: 'dict_node'\""]);
    }
}
