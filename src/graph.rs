//! Resource dependency graph: a port of cfn-lint's `graph.Graph`, as a plain edge list (no graph crate).
//!
//! Edges come from `DependsOn`, `Ref`, `Fn::GetAtt` and `Fn::Sub`, added in that order, which is also the order
//! cfn-lint's multigraph keeps parallel edges in. Only edges that start at a resource are kept: parameters and
//! outputs can never be on a path between two resources.
use crate::load::{Kind, Node};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Label {
    DependsOn,
    Ref,
    GetAtt,
}

impl Label {
    pub fn name(self) -> &'static str {
        match self {
            Label::DependsOn => "DependsOn",
            Label::Ref => "Ref",
            Label::GetAtt => "GetAtt",
        }
    }
}

pub struct Edge {
    pub from: String,
    pub to: String,
    pub label: Label,
    /// cfn-lint's `source_paths`: where inside the resource the reference sits (`["DependsOn"]` for DependsOn).
    pub path: Vec<String>,
}

pub struct Graph {
    pub edges: Vec<Edge>,
}

/// A scalar as cfn-lint sees a string. `Node::as_str` also refuses a plain `y` or `n`, which cfn-lint keeps as strings
/// (its loader only turns yes/no/true/false/on/off into booleans); mapping keys are always strings there.
pub fn sval(n: &Node) -> Option<&str> {
    match &n.kind {
        Kind::Scalar { value, plain: true } if matches!(value.to_ascii_lowercase().as_str(), "y" | "n") => Some(value),
        _ => n.as_str(),
    }
}

pub fn kstr(k: &Node) -> Option<&str> {
    match &k.kind {
        Kind::Scalar { value, .. } => Some(value),
        _ => None,
    }
}

/// Mapping lookup by key text, the last duplicate winning.
pub fn child<'a>(n: &'a Node, key: &str) -> Option<&'a Node> {
    n.entries().iter().rev().find(|(k, _)| kstr(k) == Some(key)).map(|(_, v)| v)
}

/// The text of a mapping key, as Python's `str()` would print it.
fn key_text(k: &Node) -> String {
    match &k.kind {
        Kind::Scalar { value, .. } => value.clone(),
        _ => String::new(),
    }
}

/// One step of a path being walked: a mapping key or a list index (turned into text only for the matches).
#[derive(Clone, Copy)]
enum Step<'a> {
    Key(&'a Node),
    Index(usize),
}

/// cfn-lint's `search_deep_keys`: every `(path, value)` of `key`; path = keys and list indexes down to and including `key`.
fn search<'a>(n: &'a Node, key: &str, path: &mut Vec<Step<'a>>, out: &mut Vec<(Vec<String>, &'a Node)>) {
    for (k, v) in n.entries() {
        path.push(Step::Key(k));
        if k.as_str() == Some(key) {
            let text = path.iter().map(|s| match s {
                Step::Key(k) => key_text(k),
                Step::Index(i) => i.to_string(),
            });
            out.push((text.collect(), v));
        }
        search(v, key, path, out);
        path.pop();
    }
    for (i, v) in n.items().iter().enumerate() {
        path.push(Step::Index(i));
        search(v, key, path, out);
        path.pop();
    }
}

pub fn deep<'a>(t: &'a Node, key: &str) -> Vec<(Vec<String>, &'a Node)> {
    let mut out = Vec::new();
    search(t, key, &mut Vec::new(), &mut out);
    out
}

/// Names of the Python regex `\${([a-zA-Z0-9.]*)}` in `s` (graph.py's `_find_parameter`).
pub fn find_parameter(s: &str) -> Vec<&str> {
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

/// Whether Python's `str.format(s)` with no arguments raises: it does on any brace that is not doubled.
fn format_raises(s: &str) -> bool {
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if (c == '{' || c == '}') && it.next_if_eq(&c).is_none() {
            return true;
        }
    }
    false
}

/// Python truthiness of a loaded value. cfn-lint's `_is_resource` returns `Resources.get(name, {})` and tests it, so a
/// resource written as a non-empty string or list is still a target, and `{}`, `""`, `0`, `false` and null are not.
pub fn truthy(n: &Node) -> bool {
    match &n.kind {
        Kind::Map(m) => !m.is_empty(),
        Kind::Seq(s) => !s.is_empty(),
        Kind::Scalar { value, .. } => match n.as_str() {
            Some(text) => !text.is_empty(),
            None => {
                let v = value.to_ascii_lowercase().replace('_', "");
                let digits = v.trim_start_matches(['+', '-']);
                let digits = ["0x", "0o", "0b"].iter().find_map(|p| digits.strip_prefix(p)).unwrap_or(digits);
                let zero = !digits.is_empty() && digits.chars().all(|c| c == '0' || c == '.') || v.parse::<f64>().is_ok_and(|x| x == 0.0);
                !(zero || matches!(v.as_str(), "" | "~" | "null" | "false" | "no" | "off"))
            }
        },
    }
}

impl Graph {
    /// None where cfn-lint ends up with `graph = None` (a template whose shape makes the build raise).
    pub fn build(t: &Node) -> Option<Graph> {
        let resources = match t.get("Resources") {
            None => &[][..],
            Some(r) if r.is_map() => r.entries(),
            Some(_) => return None,
        };
        // cfn-lint labels each node with `str.format(f"{id}\\n<{type}>")`: a single brace in a name or a type makes
        // `format` raise, and so does a `Parameters` section that is not a mapping. Any exception leaves no graph.
        let label_raises = |section: &Node, typed: bool| {
            section.entries().iter().any(|(k, v)| {
                let ty = v.get("Type").and_then(Node::as_str);
                (!typed || v.is_map() && (ty.is_some() || v.get("Type").is_none()))
                    && (kstr(k).is_some_and(format_raises) || typed && ty.is_some_and(format_raises))
            })
        };
        if let Some(r) = t.get("Resources")
            && label_raises(r, true)
        {
            return None;
        }
        match t.get("Parameters") {
            None => {}
            Some(p) if p.is_map() => {
                if label_raises(p, true) {
                    return None;
                }
            }
            Some(_) => return None,
        }
        if let Some(o) = t.get("Outputs").filter(|o| o.is_map())
            && label_raises(o, false)
        {
            return None;
        }
        let is_resource = |name: &str| t.get("Resources").and_then(|r| child(r, name)).is_some_and(truthy);
        let mut edges = Vec::new();
        for (k, v) in resources {
            let (Some(from), true) = (kstr(k), v.is_map()) else { continue };
            // `resourceVals.get("Type", "")`: a missing `Type` is the empty string, only a non-string one is skipped
            if v.get("Type").is_some_and(|t| sval(t).is_none()) {
                continue;
            }
            let Some(dep) = v.get("DependsOn") else { continue };
            let targets: Vec<&Node> = if dep.is_seq() { dep.items().iter().collect() } else { vec![dep] };
            for to in targets.iter().filter_map(|n| sval(n)).filter(|n| is_resource(n)) {
                edges.push(Edge { from: from.into(), to: to.into(), label: Label::DependsOn, path: vec!["DependsOn".into()] });
            }
        }
        // `path` is [section, name, ..., key]; only Resources can start an edge we keep.
        let mut add = |path: &[String], to: &str, label: Label| {
            edges.push(Edge { from: path[1].clone(), to: to.into(), label, path: path[2..path.len() - 1].to_vec() });
        };
        for (path, value) in deep(t, "Ref") {
            if path[0] == "Resources"
                && let Some(to) = sval(value).filter(|n| is_resource(n))
            {
                add(&path, to, Label::Ref);
            }
        }
        for (path, value) in deep(t, "Fn::GetAtt") {
            if path[0] != "Resources" {
                continue;
            }
            if value.is_seq() && value.items().len() == 2 {
                if let Some(to) = sval(&value.items()[0]).filter(|n| is_resource(n)) {
                    add(&path, to, Label::GetAtt);
                }
            } else if let Some(s) = sval(value)
                && s.contains('.')
                && let to = s.split('.').next().unwrap_or("")
                && is_resource(to)
            {
                add(&path, to, Label::GetAtt);
            }
        }
        for (path, value) in deep(t, "Fn::Sub") {
            if path[0] != "Resources" {
                continue;
            }
            let (text, vars) = match value.items() {
                [] if value.is_seq() => continue,
                [a, b] => (sval(a), Some(b)),
                [a, ..] => (sval(a), None),
                [] => (sval(value), None),
            };
            for name in find_parameter(text.unwrap_or("")) {
                if let Some(v) = vars {
                    // Python `name not in vars`: key of a mapping, item of a list, substring of a string
                    let held = match &v.kind {
                        Kind::Map(m) => m.iter().any(|(k, _)| kstr(k) == Some(name)),
                        Kind::Seq(s) => s.iter().any(|x| sval(x) == Some(name)),
                        // TypeError in Python for a non-string scalar: the graph is dropped
                        Kind::Scalar { .. } => sval(v)?.contains(name),
                    };
                    if held {
                        continue;
                    }
                }
                let target = name.split('.').next().unwrap_or("");
                if is_resource(target) {
                    add(&path, target, if name.contains('.') { Label::GetAtt } else { Label::Ref });
                }
            }
        }
        Some(Graph { edges })
    }

    /// Edges `from` -> `to`, parallel edges in insertion order.
    pub fn between<'a>(&'a self, from: &'a str, to: &'a str) -> impl Iterator<Item = &'a Edge> {
        self.edges.iter().filter(move |e| e.from == from && e.to == to)
    }
}

/// networkx's `find_cycle(G, start)` on a MultiDiGraph: `adj[u]` lists `(v, key)` in networkx's order (targets by first
/// insertion, then keys). Returns the edges `(u, v, key)` of the first cycle its depth-first walk closes.
fn find_cycle(adj: &[Vec<(usize, usize)>], start: usize) -> Option<Vec<(usize, usize, usize)>> {
    use std::collections::HashSet;
    let mut visited_edges = HashSet::new();
    let mut next = vec![0usize; adj.len()];
    let mut stack = vec![start];
    let mut edges: Vec<(usize, usize, usize)> = Vec::new();
    let mut active = HashSet::from([start]);
    let mut previous_head = None;
    while let Some(&cur) = stack.last() {
        let Some(&(v, k)) = adj[cur].get(next[cur]) else {
            stack.pop();
            continue;
        };
        next[cur] += 1;
        if !visited_edges.insert((cur, v, k)) {
            continue;
        }
        stack.push(v);
        if previous_head.is_some_and(|ph| cur != ph) {
            loop {
                let Some(popped) = edges.pop() else {
                    active = HashSet::from([cur]);
                    break;
                };
                active.remove(&popped.1);
                if edges.last().is_some_and(|l| l.1 == cur) {
                    break;
                }
            }
        }
        edges.push((cur, v, k));
        if active.contains(&v) {
            let i = edges.iter().position(|e| e.0 == v).unwrap_or(edges.len() - 1);
            return Some(edges[i..].to_vec());
        }
        active.insert(v);
        previous_head = Some(v);
    }
    None
}

impl Graph {
    /// cfn-lint's `get_cycles` for the given start resources: the `(from, to)` of every distinct edge (parallel edges
    /// count separately; `keep` says which edges still exist) on the cycle found from each start, in the order found.
    pub fn cycles(&self, starts: &[&str], keep: &dyn Fn(&Edge) -> bool) -> Vec<(String, String)> {
        let mut names: Vec<&str> = Vec::new();
        let mut adj: Vec<Vec<(usize, usize)>> = Vec::new();
        fn id<'a>(n: &'a str, names: &mut Vec<&'a str>, adj: &mut Vec<Vec<(usize, usize)>>) -> usize {
            names.iter().position(|x| *x == n).unwrap_or_else(|| {
                names.push(n);
                adj.push(Vec::new());
                adj.len() - 1
            })
        }
        // networkx keeps `succ[u]` as target groups in order of first insertion; each group holds keys 0, 1, ...
        let mut groups: Vec<Vec<(usize, Vec<bool>)>> = Vec::new(); // per node: (target, kept flag per key)
        for e in &self.edges {
            let u = id(&e.from, &mut names, &mut adj);
            let v = id(&e.to, &mut names, &mut adj);
            while groups.len() < names.len() {
                groups.push(Vec::new());
            }
            match groups[u].iter_mut().find(|g| g.0 == v) {
                Some(g) => g.1.push(keep(e)),
                None => groups[u].push((v, vec![keep(e)])),
            }
        }
        for (u, g) in groups.iter().enumerate() {
            for (v, kept) in g {
                adj[u].extend(kept.iter().enumerate().filter(|(_, k)| **k).map(|(k, _)| (*v, k)));
            }
        }
        let mut result: Vec<(usize, usize, usize)> = Vec::new();
        for start in starts {
            // networkx treats an unknown name as an iterable of nodes: a string is walked character by character
            let begin: Vec<usize> = match names.iter().position(|x| x == start) {
                Some(i) => vec![i],
                None => start.chars().filter_map(|c| names.iter().position(|x| x.len() == c.len_utf8() && x.starts_with(c))).collect(),
            };
            for b in begin {
                if let Some(cycle) = find_cycle(&adj, b) {
                    for e in cycle {
                        if !result.contains(&e) {
                            result.push(e);
                        }
                    }
                    break;
                }
            }
        }
        result.into_iter().map(|(u, v, _)| (names[u].to_string(), names[v].to_string())).collect()
    }
}

/// Is `n` a one-key mapping whose key is an intrinsic function name (cfn-lint's `is_function`)?
fn is_intrinsic(n: &Node) -> bool {
    const NAMES: [&str; 22] = [
        "Fn::Base64", "Fn::Cidr", "Fn::Contains", "Fn::FindInMap", "Fn::GetAtt", "Fn::GetAZs", "Fn::GetStackOutput", "Fn::If",
        "Fn::ImportValue", "Fn::Join", "Fn::Length", "Fn::Select", "Fn::Split", "Fn::Sub", "Fn::ToJsonString", "Fn::Transform",
        "Ref", "Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition",
    ];
    matches!(n.entries(), [(k, _)] if kstr(k).is_some_and(|k| NAMES.contains(&k)))
}

/// SAM `Globals` merge rules (cfn-lint's `_sam_globals._merge`): local wins, mappings merge, lists concatenate.
fn merge(global: &Node, local: &Node) -> Node {
    if global.is_map() && local.is_map() {
        if is_intrinsic(global) || is_intrinsic(local) {
            return local.clone();
        }
        let mut entries: Vec<(Node, Node)> = global.entries().to_vec();
        for (k, v) in local.entries() {
            match entries.iter().position(|(g, _)| kstr(g) == kstr(k)) {
                Some(i) => entries[i].1 = merge(&entries[i].1, v),
                None => entries.push((k.clone(), v.clone())),
            }
        }
        return Node { kind: Kind::Map(entries), start: local.start, end: local.end };
    }
    if global.is_seq() && local.is_seq() {
        let items = global.items().iter().chain(local.items()).cloned().collect();
        return Node { kind: Kind::Seq(items), start: local.start, end: local.end };
    }
    local.clone()
}

/// cfn-lint's `merge_globals`: the template with SAM `Globals` folded into the resources they apply to.
pub fn merge_globals(t: &Node) -> Node {
    const MAP: [(&str, &str); 8] = [
        ("Function", "AWS::Serverless::Function"),
        ("Api", "AWS::Serverless::Api"),
        ("HttpApi", "AWS::Serverless::HttpApi"),
        ("SimpleTable", "AWS::Serverless::SimpleTable"),
        ("StateMachine", "AWS::Serverless::StateMachine"),
        ("LayerVersion", "AWS::Serverless::LayerVersion"),
        ("CapacityProvider", "AWS::Serverless::CapacityProvider"),
        ("WebSocketApi", "AWS::Serverless::WebSocketApi"),
    ];
    let mut out = t.clone();
    let (Some(globals), Some(resources)) = (t.get("Globals").filter(|g| g.is_map()), t.get("Resources").filter(|r| r.is_map())) else { return out };
    let mut by_type: Vec<(&str, &Node)> = Vec::new();
    for (k, v) in globals.entries() {
        if let (Some(ty), true) = (kstr(k).and_then(|k| MAP.iter().find(|(n, _)| *n == k)), v.is_map()) {
            by_type.retain(|(t, _)| *t != ty.1);
            by_type.push((ty.1, v));
        }
    }
    let mut merged: Vec<(String, Node)> = Vec::new();
    for (k, r) in resources.entries() {
        let (Some(name), Some(ty)) = (kstr(k), r.get("Type").and_then(Node::as_str)) else { continue };
        let Some((_, g)) = by_type.iter().find(|(t, _)| *t == ty) else { continue };
        let ignore = r.get("IgnoreGlobals");
        if ignore.is_some_and(|i| i.as_str() == Some("*")) {
            continue;
        }
        let mut g = (*g).clone();
        if let (Some(i), Kind::Map(m)) = (ignore.filter(|i| i.is_seq()), &mut g.kind) {
            m.retain(|(k, _)| !i.items().iter().any(|x| kstr(x) == kstr(k)));
        }
        let local = r.get("Properties").filter(|p| p.is_map()).cloned().unwrap_or(Node { kind: Kind::Map(Vec::new()), start: r.start, end: r.end });
        merged.push((name.to_string(), merge(&g, &local)));
    }
    let Kind::Map(top) = &mut out.kind else { return out };
    let Some((_, Node { kind: Kind::Map(res), .. })) = top.iter_mut().rev().find(|(k, _)| kstr(k) == Some("Resources")) else { return out };
    for (name, props) in merged {
        if let Some((_, Node { kind: Kind::Map(fields), .. })) = res.iter_mut().rev().find(|(k, _)| kstr(k) == Some(name.as_str())) {
            match fields.iter_mut().rev().find(|(k, _)| kstr(k) == Some("Properties")) {
                Some((_, v)) => *v = props,
                None => fields.push((Node { kind: Kind::Scalar { value: "Properties".into(), plain: true }, start: props.start, end: props.start }, props)),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_parameter_follows_the_python_regex() {
        assert_eq!(find_parameter("a ${A.b} ${ x} ${!L} ${} ${B"), ["A.b", ""]);
    }
}
