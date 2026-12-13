//! More plain `CloudFormationLintRule` classes (`match(self, cfn)` walks the template itself). Called from
//! `rules_misc::run`, which applies the same switches (SAM, merge keys) and the same proven/unproven gate.
//!
//! Where the original raises (an unhashable value in a dict key, `value[1]` on something that has none) it reports
//! E0002 and loses every match of the rule; here the function returns `None` and the rule is silent.
use crate::load::Node;

/// `str(key)`: a string key as it is, any other key as its Python text.
fn show(k: &Node) -> String {
    k.as_str().map(str::to_string).unwrap_or_else(|| crate::load::py_str(k))
}
use crate::rules::Finding;
use crate::schema::{Py, py, py_eq};

fn hashable(p: &Py) -> bool {
    !matches!(p, Py::List(_) | Py::Dict(_))
}

type Val<'a> = (Py<'a>, Py<'a>, Py<'a>);

fn same(a: &Val, b: &Val) -> bool {
    py_eq(&a.0, &b.0) && py_eq(&a.1, &b.1) && py_eq(&a.2, &b.2)
}

/// E3022 `get_values`: the string literals a `SubnetId` stands for, with the conditions it sits under. `Err(Some(e))`
/// is the text of the exception `Fn::GetAtt` raises, `Err(None)` a case not ported.
fn values<'a>(n: Option<&'a Node>, rc: &Py<'a>, pc: &Py<'a>, out: &mut Vec<Val<'a>>) -> Result<(), Option<String>> {
    let Some(n) = n else {
        out.push((rc.clone(), pc.clone(), Py::None));
        return Ok(());
    };
    if !n.is_map() {
        out.push((rc.clone(), pc.clone(), py(n)));
        return Ok(());
    }
    let [(key, value)] = n.entries() else { return Ok(()) };
    match key.as_str() {
        Some("Fn::If") if value.is_seq() && value.items().len() == 3 => {
            let it = value.items();
            let pc = py(&it[0]);
            values(Some(&it[1]), rc, &pc, out)?;
            values(Some(&it[2]), rc, &pc, out)?;
        }
        Some("Ref") => values(Some(value), rc, pc, out)?,
        Some("Fn::GetAtt") => {
            let parts: Vec<String> = match py(value) {
                Py::Str(s) => {
                    // `value[1]` is a character; `".".join(value)` joins the characters
                    let chars: Vec<String> = s.chars().map(String::from).collect();
                    if chars.len() < 2 {
                        return Err(Some("string index out of range".into()));
                    }
                    chars
                }
                Py::List(_) => {
                    let it = value.items();
                    if it.len() < 2 {
                        return Err(Some("list index out of range".into()));
                    }
                    // `isinstance(value[1], str)` false: the value is skipped, the rule goes on (Linux lot 3028 lo/000077)
                    if !matches!(py(&it[1]), Py::Str(_)) {
                        return Ok(());
                    }
                    let mut parts = Vec::new();
                    for (i, x) in it.iter().enumerate() {
                        match py(x) {
                            Py::Str(s) => parts.push(s.to_string()),
                            _ => return Err(Some(format!("sequence item {i}: expected str instance, {} found", type_name(x)))),
                        }
                    }
                    parts
                }
                // `value[1]` of a mapping without the key 1
                Py::Dict(_) if !value.entries().iter().any(|(k, _)| matches!(py(k), Py::Int(_) | Py::Bool(_) | Py::Float(_))) => return Err(Some("1".into())),
                Py::Int(_) | Py::Bool(_) | Py::Float(_) | Py::None => return Err(Some(format!("'{}' object is not subscriptable", type_name(value)))),
                _ => return Err(None),
            };
            out.push((rc.clone(), pc.clone(), Py::Str(parts.join(".").into())));
        }
        _ => {}
    }
    Ok(())
}

/// E3022: one `AWS::EC2::SubnetRouteTableAssociation` per subnet.
pub fn e3022(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    let mut all: Vec<(String, &Node, Vec<Val>)> = Vec::new();
    let mut seen: Vec<(Val, Vec<String>)> = Vec::new();
    for (k, v) in crate::rules_misc::resources(t) {
        if v.get("Type").and_then(Node::as_str) != Some("AWS::EC2::SubnetRouteTableAssociation") {
            continue;
        }
        let Some(props) = v.get("Properties").filter(|p| crate::rules_misc::truthy(p)) else { continue };
        if !props.is_map() {
            // `.get` on a string, a list, a number: cfn-lint raises and loses the rule's matches
            out.push(raised("E3022", format!("'{}' object has no attribute 'get'", type_name(props))));
            return Some(());
        }
        let rc = v.get("Condition").map(py).unwrap_or(Py::None);
        let mut vals = Vec::new();
        match values(props.get("SubnetId"), &rc, &Py::None, &mut vals) {
            Ok(()) => {}
            Err(None) => return None,
            Err(Some(e)) => {
                out.push(raised("E3022", e));
                return Some(());
            }
        }
        // `associated_resources[value]` hashes each `(condition, condition, subnet)` in turn
        if let Some(bad) = vals.iter().find_map(|x| [&x.0, &x.1, &x.2].into_iter().find(|p| !hashable(p))) {
            let ty = match bad {
                Py::List(_) => "list_node",
                Py::Dict(_) => "dict_node",
                _ => return None,
            };
            out.push(raised("E3022", format!("unhashable type: '{ty}'")));
            return Some(());
        }
        let name = k.py_key()?;
        for val in &vals {
            match seen.iter_mut().find(|(s, _)| same(s, val)) {
                Some((_, names)) => names.push(name.clone()),
                None => seen.push((val.clone(), vec![name.clone()])),
            }
        }
        all.push((name, k, vals));
    }
    let names_of = |v: &Val| seen.iter().find(|(s, _)| same(s, v)).map(|(_, n)| n.clone()).unwrap_or_default();
    for (name, k, vals) in &all {
        for val in vals {
            let bare: Val = (Py::None, Py::None, val.2.clone());
            let mut others: Vec<String> = Vec::new();
            let mine = names_of(val);
            if mine.len() > 1 {
                others.extend(mine.into_iter().filter(|x| x != name));
            }
            if !same(val, &bare) {
                others.extend(names_of(&bare));
            }
            if others.is_empty() {
                continue;
            }
            let (_, resource) = crate::rules_misc::resources(t).into_iter().find(|(rk, _)| rk.py_key().as_ref() == Some(name)).map(|(a, b)| (a, b))?;
            let props = resource.entry("Properties")?;
            let at = props.1.entry("SubnetId").map(|e| &e.0).unwrap_or(&props.0);
            let shown = |id: &str| all.iter().find(|a| a.0 == id).map(|a| show(a.1)).unwrap_or_else(|| id.to_string());
            let message = format!("SubnetId in {} is also associated with {}", show(k), others.iter().map(|o| shown(o)).collect::<Vec<_>>().join(", "));
            let path = vec!["Resources".into(), crate::rules::seg_key(k), "Properties".into(), "SubnetId".into()];
            out.push(Finding { path: Some(path), parent: None, rule: "E3022", message, start: at.start, end: at.end });
        }
    }
    Some(())
}

/// Python's name for the type of a loaded value, as in an `AttributeError` message.
pub(crate) fn type_name(n: &Node) -> &'static str {
    match py(n) {
        Py::List(_) if n.is_seq() => "list_node",
        Py::Dict(_) => "dict_node",
        Py::Str(_) => "str_node",
        Py::Bool(_) => "bool",
        Py::Int(_) | Py::BigInt(_) => "int",
        Py::Float(_) => "float",
        Py::None => "NoneType",
        Py::Date(..) => "datetime.date",
        Py::DateTime(_) => "datetime.datetime",
        _ => "object",
    }
}

pub(crate) fn raised(rule: &str, what: String) -> Finding {
    let message = format!("Unknown exception while processing rule {rule}: {}", crate::load::py_repr(&what));
    let at = crate::load::Pos { line: 1, col: 1 };
    Finding { path: None, parent: None, rule: "E0002", message, start: at, end: crate::load::Pos { line: 1, col: 2 } }
}

/// E0002 for a template whose `Parameters` is not a mapping: W2001 and W2501 call `.keys()` on it and E3007 tests a
/// name against it. cfn-lint 1.61.0 crashes outright when a Transform is present, so those templates are left alone.
pub fn e0002_parameters(t: &Node, out: &mut Vec<Finding>) -> Option<()> {
    if t.get("Transform").is_some() {
        return Some(());
    }
    let p = t.get("Parameters").filter(|p| !p.is_map())?;
    let ty = type_name(p);
    // W2001 raises earlier on an empty `Fn::Sub: []` (rules::w2001 prints that one)
    let mut subs = Vec::new();
    t.deep("Fn::Sub", &mut subs);
    let sub_raises = subs.iter().any(|s| s.is_seq() && s.items().is_empty());
    for rule in ["W2001", "W2501"] {
        if !(rule == "W2001" && sub_raises) {
            out.push(raised(rule, format!("'{ty}' object has no attribute 'keys'")));
        }
    }
    if !p.is_seq() && p.as_str().is_none() && !crate::rules_misc::resources(t).is_empty() {
        out.push(raised("E3007", format!("argument of type '{ty}' is not iterable")));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    //! Expected lines are cfn-lint 1.61.0's output (probe snip26/e3022a.yaml).
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        if super::e3022(&t, &mut out).is_none() {
            out.clear();
        }
        out.iter().map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect()
    }

    #[test]
    fn e3022_follows_cfn_lint() {
        let y = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/solo/e3022a.yaml")).unwrap();
        assert_eq!(
            lint(&y),
            [
                "11:5:11:15:E3022:SubnetId in A1 is also associated with A2",
                "15:5:15:15:E3022:SubnetId in A2 is also associated with A1",
                "22:7:22:15:E3022:SubnetId in A3 is also associated with A4",
                "32:7:32:15:E3022:SubnetId in A5 is also associated with A4",
                "32:7:32:15:E3022:SubnetId in A5 is also associated with A6",
                "42:7:42:15:E3022:SubnetId in A7 is also associated with A8",
                "47:7:47:15:E3022:SubnetId in A8 is also associated with A7",
            ]
        );
    }

    #[test]
    fn e0002_when_parameters_is_not_a_mapping() {
        let run = |y: &str| {
            let t = load(y).ok().flatten().unwrap();
            let mut out = Vec::new();
            let _ = super::e0002_parameters(&t, &mut out);
            out.iter().map(|f| f.message.clone()).collect::<Vec<_>>()
        };
        // cfn-lint 1.61.0 (snip26/p_1.yaml, p_2.yaml)
        assert_eq!(
            run("Parameters: 5\nResources:\n  Db:\n    Type: AWS::SNS::Topic\n"),
            [
                "Unknown exception while processing rule W2001: \"'int' object has no attribute 'keys'\"",
                "Unknown exception while processing rule W2501: \"'int' object has no attribute 'keys'\"",
                "Unknown exception while processing rule E3007: \"argument of type 'int' is not iterable\"",
            ]
        );
        assert_eq!(run("Parameters: [a]\nResources:\n  Db:\n    Type: AWS::SNS::Topic\n").len(), 2);
        assert!(run("Parameters: {}\nResources: {}\n").is_empty());
        assert!(run("Transform: X\nParameters: 5\n").is_empty());
    }

    #[test]
    fn an_unhashable_value_silences_the_rule() {
        let y = "Resources:\n  A:\n    Type: AWS::EC2::SubnetRouteTableAssociation\n    Properties:\n      SubnetId: [a]\n  B:\n    Type: AWS::EC2::SubnetRouteTableAssociation\n    Properties:\n      SubnetId: a\n  C:\n    Type: AWS::EC2::SubnetRouteTableAssociation\n    Properties:\n      SubnetId: a\n";
        // cfn-lint hashes `(None, None, [a])` and prints the E0002 line alone
        let raised = lint(y);
        assert_eq!(raised.len(), 1);
        assert!(raised[0].ends_with("E0002:Unknown exception while processing rule E3022: \"unhashable type: 'list_node'\""), "{raised:?}");
    }
}
