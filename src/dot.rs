//! `--build-graph`: the `<template>.dot` file of cfn-lint (`Graph.to_dot` through networkx and pydot 4), byte for byte.
//! Only resources are nodes and only edges between resources are written, grouped the way networkx walks a multigraph.
use crate::graph::{Graph, child, kstr, sval};
use crate::load::{Kind, Node};

const KEYWORDS: [&str; 6] = ["graph", "subgraph", "digraph", "node", "edge", "strict"];

fn quoted(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn dbl(s: &str) -> bool {
    s.len() >= 2 && s.starts_with('"') && s.ends_with('"')
}

fn numeric(s: &str) -> bool {
    let (a, b) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let digits = |x: &str| x.bytes().all(|c| c.is_ascii_digit());
    match b {
        None => !a.is_empty() && digits(a),
        Some(b) => digits(a) && digits(b) && !(a.is_empty() && b.is_empty()),
    }
}

/// pydot `any_needs_quotes`: `Some(true)`, `Some(false)` or undecided.
fn any_needs_quotes(s: &str) -> Option<bool> {
    if s.chars().all(|c| c.is_numeric()) && !s.is_empty() {
        return Some(false);
    }
    if !s.is_empty() && s.chars().all(char::is_alphanumeric) {
        return Some(s.chars().next().is_some_and(|c| c.is_numeric()));
    }
    let html = s.len() >= 2 && s.starts_with('<') && s.ends_with('>');
    if s.chars().any(|c| c as u32 > 0x7f || c == '\0') && !dbl(s) && !html {
        return Some(true);
    }
    if numeric(s) || dbl(s) || html {
        return Some(false);
    }
    None
}

fn id_re(s: &str) -> bool {
    let b = s.as_bytes();
    let head = |c: u8| c == b'_' || c.is_ascii_alphabetic();
    if b.is_empty() || !head(b[0]) {
        return false;
    }
    if b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return true;
    }
    let last = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'"';
    b[1..].iter().all(|c| last(*c) || *c == b':') && last(b[b.len() - 1]) && b.len() > 1
}

fn id_needs_quotes(s: &str) -> bool {
    if KEYWORDS.contains(&s.to_lowercase().as_str()) {
        return false;
    }
    if let Some(r) = any_needs_quotes(s) {
        return r;
    }
    if id_re(s) {
        return false;
    }
    if let Some((a, b)) = s.split_once(':').filter(|(_, b)| !b.contains(':')) {
        return id_needs_quotes(a) || id_needs_quotes(b);
    }
    true
}

fn quote_id(s: &str, unquoted: &[&str]) -> String {
    let low = s.to_lowercase();
    if s.is_empty() || unquoted.contains(&low.as_str()) {
        return s.to_string();
    }
    if KEYWORDS.contains(&low.as_str()) || id_needs_quotes(s) {
        return quoted(s);
    }
    s.to_string()
}

fn quote_attr(s: &str) -> String {
    if KEYWORDS.contains(&s.to_lowercase().as_str()) {
        return quoted(s);
    }
    match any_needs_quotes(s) {
        Some(false) => s.to_string(),
        _ => quoted(s),
    }
}

/// pydot `Edge.parse_node_ref`.
fn endpoint(s: &str) -> String {
    if dbl(s) {
        return s.to_string();
    }
    match s.rfind(':') {
        Some(i) if i > 0 => format!("{}:{}", quote_id(&s[..i], &[]), quote_id(&s[i + 1..], &[])),
        _ => quote_id(s, &[]),
    }
}

/// Python's `str.format` of a string without arguments, once the braces are known to be doubled.
fn unbrace(s: &str) -> String {
    s.replace("{{", "{").replace("}}", "}")
}

/// `json.dumps(json.dumps(path))` of the places inside a resource, indexes as numbers.
fn source_paths(resource: &Node, path: &[String]) -> String {
    let (mut cur, mut parts) = (Some(resource), Vec::new());
    for seg in path {
        match cur.map(|n| &n.kind) {
            Some(Kind::Seq(_)) => {
                parts.push(seg.clone());
                cur = seg.parse::<usize>().ok().and_then(|i| cur.and_then(|n| n.items().get(i)));
            }
            _ => {
                let mut s = String::new();
                crate::format::quote(seg, &mut s);
                parts.push(s);
                cur = cur.and_then(|n| child(n, seg));
            }
        }
    }
    let mut outer = String::new();
    crate::format::quote(&format!("[{}]", parts.join(", ")), &mut outer);
    outer
}

/// The DOT text of the graph of `t` (already transformed), `None` where cfn-lint builds no graph.
pub fn render(t: &Node) -> Option<String> {
    let graph = Graph::build(t)?;
    let mut nodes: Vec<(&str, &Node, &str)> = Vec::new();
    if let Some(r) = t.get("Resources") {
        for (k, v) in r.entries() {
            // a missing Type is "" for cfn-lint, a Type that is not a string leaves the resource without a node
            let ty = match v.get("Type") {
                None => Some(""),
                Some(x) => sval(x),
            };
            if let (Some(id), true, Some(ty)) = (kstr(k), v.is_map(), ty) {
                nodes.push((id, v, ty));
            }
        }
    }
    // cfn-lint lets a resource without Type (its type is "") keep its DependsOn edges, which `Graph::build` skips
    let is_resource = |n: &str| t.get("Resources").and_then(|r| child(r, n)).is_some_and(crate::graph::truthy);
    let mut edges: Vec<(String, String, crate::graph::Label, Vec<String>)> = Vec::new();
    for (id, v, _) in &nodes {
        let Some(dep) = v.get("DependsOn") else { continue };
        let targets: Vec<&Node> = if dep.is_seq() { dep.items().iter().collect() } else { vec![dep] };
        for to in targets.iter().filter_map(|n| sval(n)).filter(|n| is_resource(n)) {
            edges.push((id.to_string(), to.to_string(), crate::graph::Label::DependsOn, vec!["DependsOn".into()]));
        }
    }
    for e in graph.edges.iter().filter(|e| e.label != crate::graph::Label::DependsOn) {
        edges.push((e.from.clone(), e.to.clone(), e.label, e.path.clone()));
    }
    // an edge end that is no node (a resource that is not a mapping) makes cfn-lint fail while it writes the file
    if edges.iter().any(|e| !nodes.iter().any(|n| n.0 == e.0) || !nodes.iter().any(|n| n.0 == e.1)) {
        return None;
    }
    // networkx creates a DependsOn target as a node when the edge is added, i.e. before that resource's own turn
    let mut order: Vec<&str> = Vec::new();
    for (id, _, _) in &nodes {
        if !order.contains(id) {
            order.push(id);
        }
        for e in edges.iter().filter(|e| e.0 == *id && e.2 == crate::graph::Label::DependsOn) {
            if !order.contains(&e.1.as_str()) {
                order.push(&e.1);
            }
        }
    }
    nodes.sort_by_key(|(id, _, _)| order.iter().position(|o| o == id));
    let mut out = String::from("digraph \"template\" {\n");
    for (id, _, ty) in &nodes {
        let label = unbrace(&format!("{id}\\n<{ty}>"));
        let label = if label.contains(':') { format!("\"{label}\"") } else { label };
        out.push_str(&format!("{} [label={}, color=black, shape=ellipse, type=Resource];\n", quote_id(id.split_once(':').filter(|(a, b)| !a.is_empty() && !b.is_empty() && !id.starts_with('"')).map_or(id, |(a, _)| a), &["graph", "node", "edge"]), quote_attr(&label)));
    }
    let known = |n: &str| nodes.iter().any(|(id, _, _)| *id == n);
    for (from, res, _) in &nodes {
        let mut targets: Vec<&str> = Vec::new();
        for e in edges.iter().filter(|e| e.0 == *from && known(&e.1)) {
            if !targets.contains(&e.1.as_str()) {
                targets.push(&e.1);
            }
        }
        for to in targets {
            for (key, e) in edges.iter().filter(|e| e.0 == *from && e.1 == to).enumerate() {
                out.push_str(&format!("{} -> {} [key={key}, source_paths={}, label={}, color=black];\n", endpoint(from), endpoint(to), quote_attr(&source_paths(res, &e.3)), e.2.name()));
            }
        }
    }
    out.push_str("}\n");
    Some(out)
}

/// [`render`] of the template as `rules::run_file` sees it: SAM Globals folded in, then the language extensions expanded.
pub fn for_template(template: &Node) -> Option<String> {
    if !template.is_map() {
        return None;
    }
    let sam = template.get("Transform").is_some_and(|x| x.items().iter().chain(Some(x)).any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")));
    let merged;
    let base = if sam {
        merged = crate::graph::merge_globals(template);
        &merged
    } else {
        template
    };
    if crate::transform::applies(base) {
        return render(&crate::transform::apply(base).ok()?);
    }
    render(base)
}
