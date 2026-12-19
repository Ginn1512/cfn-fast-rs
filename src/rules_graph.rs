//! Rules that read the resource dependency graph (`graph.rs`).
use crate::graph::{Graph, child, kstr, sval};
use crate::load::{Node, py_repr};
use crate::rules::Finding;

/// cfn-lint's resource-level `Metadata: cfn-lint: config: ignore_checks` (exact rule ids): the runner drops a match
/// whose path is `Resources/<name>/...` when that resource lists the rule.
fn ignored_on(t: &Node, name: &str, rule: &str) -> bool {
    let list = t.get("Resources").and_then(|r| child(r, name)).filter(|r| crate::rules_misc::has_type(r)).and_then(|r| r.get("Metadata")).and_then(|m| m.get("cfn-lint")).and_then(|c| c.get("config")).and_then(|c| c.get("ignore_checks"));
    list.is_some_and(|l| l.items().iter().any(|x| x.as_str() == Some(rule)))
}

/// W3005: a `DependsOn` that a Ref, Fn::GetAtt or Fn::Sub already enforces.
pub fn w3005(t: &Node, out: &mut Vec<Finding>) {
    let Some(graph) = Graph::build(t) else { return };
    for (key, resource) in t.get("Resources").map(Node::entries).unwrap_or_default() {
        let Some(from) = kstr(key) else { continue };
        // cfn-lint reaches `Resources/*/DependsOn` only through the patternProperties '^[a-zA-Z0-9]+$' of Resources:
        // a name that fails it (E3001) is never validated further, so its DependsOn is never looked at
        if from.is_empty() || !from.chars().all(|c| c.is_ascii_alphanumeric()) || ignored_on(t, from, "W3005") {
            continue;
        }
        // a lone string is reported at the `DependsOn` key (cfn-lint's path for it ends there); list items at themselves
        let Some((dep_key, dep)) = resource.entries().iter().rev().find(|(k, _)| k.as_str() == Some("DependsOn")) else { continue };
        let targets = if dep.is_seq() { dep.items() } else { std::slice::from_ref(dep) };
        for (idx, node) in targets.iter().enumerate() {
            let Some(to) = sval(node) else { continue };
            let at = if dep.is_seq() { node } else { dep_key };
            for edge in graph.between(from, to).filter(|e| e.label != crate::graph::Label::DependsOn) {
                let path: Vec<&str> = ["Resources", from].into_iter().chain(edge.path.iter().map(String::as_str)).collect();
                out.push(Finding {
                    path: Some(if dep.is_seq() { vec!["Resources".into(), from.into(), "DependsOn".into(), idx.into()] } else { vec!["Resources".into(), from.into(), "DependsOn".into()] }),
                    parent: None,
                    rule: "W3005",
                    message: format!("{} dependency already enforced by a {} at {}", py_repr(to), py_repr(edge.label.name()), py_repr(&path.join("/"))),
                    start: at.start,
                    end: at.end,
                });
            }
        }
    }
}

/// Properties of the CloudFormation type behind each SAM resource type (cfn-lint's `_sam_resources`: schema properties
/// plus the extra SAM names), dumped from cfn-lint 1.61.0 (us-east-1).
const SAM_PROPERTIES: &[(&str, &[&str])] = &[
    ("AWS::Serverless::Function", &["AcceleratorConfig", "Architectures", "Arn", "AssumeRolePolicyDocument", "CapacityProviderConfig", "Code", "CodeSigningConfigArn", "CodeUri", "DeadLetterConfig", "Description", "DurableConfig", "Environment", "EphemeralStorage", "FileSystemConfigs", "FunctionName", "FunctionScalingConfig", "Handler", "ImageConfig", "ImageUri", "KmsKeyArn", "Layers", "LoggingConfig", "MemorySize", "PackageType", "PermissionsBoundary", "Policies", "PublishToLatestPublished", "RecursiveLoop", "ReservedConcurrentExecutions", "Role", "RolePath", "Runtime", "RuntimeConfig", "RuntimeManagementConfig", "SnapStart", "SnapStartResponse", "Tags", "TenancyConfig", "Timeout", "Tracing", "TracingConfig", "VpcConfig"]),
    ("AWS::Serverless::Api", &["ApiKeySourceType", "BinaryMediaTypes", "Body", "BodyS3Location", "CloneFrom", "DefinitionBody", "DefinitionUri", "Description", "DisableExecuteApiEndpoint", "EndpointAccessMode", "EndpointConfiguration", "FailOnWarnings", "MinimumCompressionSize", "Mode", "Name", "Parameters", "Policy", "RestApiId", "RootResourceId", "SecurityPolicy", "Tags", "Version"]),
    ("AWS::Serverless::HttpApi", &["ApiEndpoint", "ApiId", "ApiKeySelectionExpression", "BasePath", "Body", "BodyS3Location", "CorsConfiguration", "CredentialsArn", "DefinitionBody", "DefinitionUri", "Description", "DisableExecuteApiEndpoint", "DisableSchemaValidation", "ExecuteApiArn", "FailOnWarnings", "IpAddressType", "Name", "ProtocolType", "RouteKey", "RouteSelectionExpression", "Tags", "Target", "Version"]),
    ("AWS::Serverless::WebSocketApi", &["ApiEndpoint", "ApiId", "ApiKeySelectionExpression", "BasePath", "Body", "BodyS3Location", "CorsConfiguration", "CredentialsArn", "DefinitionBody", "DefinitionUri", "Description", "DisableExecuteApiEndpoint", "DisableSchemaValidation", "ExecuteApiArn", "FailOnWarnings", "IpAddressType", "Name", "ProtocolType", "RouteKey", "RouteSelectionExpression", "Tags", "Target", "Version"]),
    ("AWS::Serverless::Application", &["Location", "NotificationARNs", "Parameters", "StackId", "Tags", "TemplateURL", "TimeoutInMinutes"]),
    ("AWS::Serverless::SimpleTable", &["Arn", "AttributeDefinitions", "BillingMode", "ContributorInsightsSpecification", "DeletionProtectionEnabled", "GlobalSecondaryIndexes", "ImportSourceSpecification", "KeySchema", "KinesisStreamSpecification", "LocalSecondaryIndexes", "OnDemandThroughput", "PointInTimeRecoverySpecification", "PrimaryKey", "ProvisionedThroughput", "ResourcePolicy", "SSESpecification", "StreamArn", "StreamSpecification", "TableClass", "TableName", "Tags", "TimeToLiveSpecification", "VectorIndexes", "WarmThroughput"]),
    ("AWS::Serverless::LayerVersion", &["CompatibleArchitectures", "CompatibleRuntimes", "Content", "ContentUri", "Description", "LayerName", "LayerVersionArn", "LicenseInfo"]),
    ("AWS::Serverless::StateMachine", &["Arn", "Definition", "DefinitionBody", "DefinitionS3Location", "DefinitionString", "DefinitionSubstitutions", "DefinitionUri", "EncryptionConfiguration", "Logging", "LoggingConfiguration", "Name", "PermissionsBoundary", "Policies", "Role", "RoleArn", "StateMachineName", "StateMachineRevisionId", "StateMachineType", "Tags", "Tracing", "TracingConfiguration"]),
];

/// cfn-lint's `_dependency_graph`: in a template with SAM resources, only edges that come from properties of the
/// underlying CloudFormation resource count (events, stages and the like belong to resources SAM generates).
fn sam_keeps(t: &Node, e: &crate::graph::Edge) -> bool {
    let Some(r) = t.get("Resources").and_then(|r| child(r, &e.from)) else { return true };
    let Some(ty) = r.get("Type").and_then(Node::as_str).filter(|ty| ty.starts_with("AWS::Serverless::")) else { return true };
    if e.path == ["DependsOn"] {
        return true;
    }
    let props = SAM_PROPERTIES.iter().find(|(n, _)| *n == ty).map_or(&[][..], |(_, p)| *p);
    let role_is_explicit = matches!(ty, "AWS::Serverless::Function" | "AWS::Serverless::StateMachine")
        && r.get("Properties").is_some_and(|p| p.get("Role").is_some())
        && e.path.get(1).is_some_and(|p| matches!(p.as_str(), "Policies" | "AssumeRolePolicyDocument" | "PermissionsBoundary" | "RolePath"));
    // cfn-lint 1.64: SAM puts an Api's Tags on the Stage it generates unless PropagateTags may be true
    let api_tags_on_stage = ty == "AWS::Serverless::Api"
        && e.path.len() > 1
        && e.path[0] == "Properties"
        && e.path[1] == "Tags"
        && r.get("Properties").filter(|p| p.is_map()).is_some_and(|p| p.get("PropagateTags").is_none_or(|v| matches!(crate::schema::py(v), crate::schema::Py::Bool(false))));
    !(role_is_explicit || api_tags_on_stage || e.path.len() < 2 || e.path[0] != "Properties" || !props.contains(&e.path[1].as_str()))
}

/// E3004: resources that depend on each other in a circle (DependsOn, Ref, Fn::GetAtt or Fn::Sub). cfn-lint 1.64
/// reports every edge of a cycle that can occur: within each strongly connected component, the edges whose `Fn::If`
/// branches can all be taken in one scenario (per region) and still close a cycle.
pub fn e3004(t: &Node, out: &mut Vec<Finding>) {
    let Some(graph) = Graph::build(t) else { return };
    let resources = t.get("Resources").map(Node::entries).unwrap_or_default();
    // cfn-lint only reports edges between nodes it typed: a dict resource whose Type is a string, or missing
    // (`resourceVals.get("Type", "")`)
    let typed = |name: &str| t.get("Resources").and_then(|r| child(r, name)).is_some_and(|v| v.is_map() && v.get("Type").is_none_or(|ty| sval(ty).is_some()));
    let sam = resources.iter().any(|(_, v)| v.get("Type").and_then(Node::as_str).is_some_and(|ty| ty.starts_with("AWS::Serverless::")));
    let kept: Vec<&crate::graph::Edge> = graph.edges.iter().filter(|e| !sam || sam_keeps(t, e)).collect();
    let mut nodes: Vec<&str> = Vec::new();
    for e in &kept {
        for n in [e.from.as_str(), e.to.as_str()] {
            if !nodes.contains(&n) {
                nodes.push(n);
            }
        }
    }
    let pairs: Vec<(usize, usize)> = kept.iter().map(|e| (nodes.iter().position(|n| *n == e.from).unwrap_or(0), nodes.iter().position(|n| *n == e.to).unwrap_or(0))).collect();
    let mut cycle: Vec<(String, String)> = Vec::new();
    for comp in scc(nodes.len(), &pairs) {
        // a component whose `Fn::If` conditions the ported solver cannot read stays silent; the others still count
        let Some(found) = realizable(t, &kept, &pairs, &comp, &|i| typed(nodes[i])) else { continue };
        cycle.extend(found.into_iter().map(|i| (kept[i].from.clone(), kept[i].to.clone())));
    }
    cycle.sort();
    cycle.dedup();
    for (from, to) in cycle {
        if !ignored_on(t, &from, "E3004")
            && let Some((key, _)) = resources.iter().rev().find(|(k, _)| kstr(k) == Some(&from))
        {
            let message = format!("Circular Dependencies for resource {from}. Circular dependency with [{to}]");
            out.push(Finding { path: Some(vec!["Resources".into(), from.as_str().into()]), parent: None, rule: "E3004", message, start: key.start, end: key.end });
        }
    }
}

/// Tarjan's strongly connected components of `0..n` under the edges.
fn scc(n: usize, edges: &[(usize, usize)]) -> Vec<Vec<usize>> {
    let mut adj = vec![Vec::new(); n];
    for &(a, b) in edges {
        adj[a].push(b);
    }
    let (mut index, mut low, mut on) = (vec![usize::MAX; n], vec![0; n], vec![false; n]);
    let (mut stack, mut out, mut next) = (Vec::new(), Vec::new(), 0);
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        // iterative DFS: (node, next child)
        let mut work = vec![(root, 0usize)];
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on[root] = true;
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i < adj[v].len() {
                let w = adj[v][*i];
                *i += 1;
                if index[w] == usize::MAX {
                    index[w] = next;
                    low[w] = next;
                    next += 1;
                    stack.push(w);
                    on[w] = true;
                    work.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(u, _)) = work.last() {
                    low[u] = low[u].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut c = Vec::new();
                    while let Some(w) = stack.pop() {
                        on[w] = false;
                        c.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out.push(c);
                }
            }
        }
    }
    out
}

/// `_edge_condition_requirements`: the `Fn::If` branches on the edge's path (`get_conditions_from_path` without the
/// resource's own `Condition`), string names only; nothing where the walk raises.
fn edge_requirements(t: &Node, e: &crate::graph::Edge) -> Vec<(String, [bool; 2])> {
    let mut path: Vec<&str> = vec!["Resources", e.from.as_str()];
    path.extend(e.path.iter().map(String::as_str));
    let mut res: Vec<(String, [bool; 2])> = Vec::new();
    let mut node = t;
    for (i, seg) in path.iter().enumerate() {
        if node.is_map() && *seg == "Fn::If" {
            let value = child(node, "Fn::If");
            let b = match path.get(i + 1) {
                None => Some([true, true]),
                Some(n) if value.is_some_and(|v| v.is_seq()) && (*n == "1" || *n == "2") => Some([*n == "1", *n == "2"]),
                _ => None,
            };
            if let (Some(b), Some(v)) = (b, value)
                && crate::graph::truthy(v)
                && v.is_seq()
                && v.items().len() == 3
            {
                let c = &v.items()[0];
                if c.is_map() || c.is_seq() {
                    return Vec::new(); // unhashable: the requirement read raises, the edge counts as unconditional
                }
                if let Some(name) = sval(c).filter(|_| matches!(crate::schema::py(c), crate::schema::Py::Str(_))) {
                    match res.iter_mut().find(|(n, _)| n == name) {
                        Some((_, s)) => *s = [s[0] || b[0], s[1] || b[1]],
                        None => res.push((name.to_string(), b)),
                    }
                }
            }
        }
        if i + 1 == path.len() {
            break;
        }
        node = match &node.kind {
            crate::load::Kind::Map(_) => match child(node, seg) {
                Some(n) => n,
                None => break, // KeyError: what was gathered stays
            },
            crate::load::Kind::Seq(items) => match seg.parse::<usize>().ok().and_then(|k| items.get(k)) {
                Some(n) => n,
                None => return Vec::new(),
            },
            _ => return Vec::new(),
        };
    }
    res
}

/// `_realizable_cycle_edges` of one component: the indices of its edges on a cycle that can occur (`None`: the
/// template's conditions are not ported).
fn realizable(t: &Node, kept: &[&crate::graph::Edge], pairs: &[(usize, usize)], comp: &[usize], typed: &dyn Fn(usize) -> bool) -> Option<Vec<usize>> {
    type Reqs = Vec<(String, [bool; 2])>;
    let mut reqs: Vec<(usize, Reqs)> = Vec::new();
    for (i, &(a, b)) in pairs.iter().enumerate() {
        if comp.contains(&a) && comp.contains(&b) && typed(a) && typed(b) {
            reqs.push((i, edge_requirements(t, kept[i])));
        }
    }
    if reqs.is_empty() {
        return Some(Vec::new());
    }
    let mut names: Vec<String> = Vec::new();
    for (_, r) in &reqs {
        for (n, _) in r {
            if !names.contains(n) && crate::conditions::built(n)? {
                names.push(n.clone());
            }
        }
    }
    let vals = |b: [bool; 2]| -> Vec<bool> { [(b[0], true), (b[1], false)].into_iter().filter(|(on, _)| *on).map(|(_, v)| v).collect() };
    let mut real: Vec<usize> = Vec::new();
    let add = |real: &mut Vec<usize>, i: usize| {
        if !real.contains(&i) {
            real.push(i);
        }
    };
    for region in crate::rules_bulk::regions() {
        if real.len() == reqs.len() {
            break;
        }
        let mut narrowed: Vec<(String, Vec<bool>)> = Vec::new();
        let mut blocked: Vec<&str> = Vec::new();
        for name in &names {
            let possible = crate::conditions::on_region(name, &region)?;
            let mut union = Vec::new();
            for (_, r) in &reqs {
                if let Some((_, b)) = r.iter().find(|(n, _)| n == name) {
                    union.extend(vals(*b));
                }
            }
            let nv: Vec<bool> = [true, false].into_iter().filter(|v| possible.contains(v) && union.contains(v)).collect();
            if nv.is_empty() {
                blocked.push(name);
            }
            narrowed.push((name.clone(), nv));
        }
        let candidates: Vec<&(usize, Reqs)> = reqs.iter().filter(|(_, r)| !r.iter().any(|(n, _)| blocked.contains(&n.as_str()))).collect();
        if candidates.is_empty() {
            continue;
        }
        let input: Vec<(String, Vec<bool>)> = narrowed.into_iter().filter(|(_, v)| !v.is_empty()).collect();
        let scenarios: Vec<Vec<(String, bool)>> = if input.is_empty() {
            vec![Vec::new()]
        } else {
            if input.iter().filter(|(_, v)| v.len() > 1).count() > 7 {
                candidates.iter().for_each(|(i, _)| add(&mut real, *i));
                continue;
            }
            let mut sc = build_scenarios(&input)?;
            if sc.is_empty() {
                let mut relaxed = Vec::new();
                for (name, _) in &input {
                    let p = crate::conditions::on_region(name, &region)?;
                    relaxed.push((name.clone(), if p.is_empty() { vec![true, false] } else { p }));
                }
                if relaxed.iter().filter(|(_, v)| v.len() > 1).count() > 7 {
                    candidates.iter().for_each(|(i, _)| add(&mut real, *i));
                    continue;
                }
                sc = build_scenarios(&relaxed)?;
            }
            sc
        };
        for scenario in scenarios {
            let present: Vec<usize> = candidates
                .iter()
                .filter(|(_, r)| r.iter().filter(|(n, _)| names.contains(n)).all(|(n, b)| scenario.iter().find(|(s, _)| s == n).is_some_and(|(_, v)| vals(*b).contains(v))))
                .map(|(i, _)| *i)
                .collect();
            let mut pn: Vec<usize> = Vec::new();
            for &i in &present {
                for x in [pairs[i].0, pairs[i].1] {
                    if !pn.contains(&x) {
                        pn.push(x);
                    }
                }
            }
            let local: Vec<(usize, usize)> = present.iter().map(|&i| (pn.iter().position(|x| *x == pairs[i].0).unwrap_or(0), pn.iter().position(|x| *x == pairs[i].1).unwrap_or(0))).collect();
            for c in scc(pn.len(), &local) {
                for (k, &i) in present.iter().enumerate() {
                    let (a, b) = local[k];
                    if (c.len() == 1 && a == c[0] && b == c[0]) || (c.len() > 1 && c.contains(&a) && c.contains(&b)) {
                        add(&mut real, i);
                    }
                }
            }
            if real.len() == reqs.len() {
                break;
            }
        }
    }
    Some(real)
}

/// `Conditions.build_scenarios` for names pinned to one value or free (True first), through the template solver.
fn build_scenarios(input: &[(String, Vec<bool>)]) -> Option<Vec<Vec<(String, bool)>>> {
    let free: Vec<&String> = input.iter().filter(|(_, v)| v.len() > 1).map(|(n, _)| n).collect();
    let pins: Vec<(String, bool)> = input.iter().filter(|(_, v)| v.len() == 1).map(|(n, v)| (n.clone(), v[0])).collect();
    let mut out = Vec::new();
    for idx in 0..1usize << free.len() {
        let mut all: Vec<(String, bool)> = free.iter().enumerate().map(|(i, n)| ((*n).clone(), idx >> (free.len() - 1 - i) & 1 == 0)).collect();
        all.extend(pins.iter().cloned());
        if crate::conditions::tpl_sat(&all)? {
            out.push(all);
        }
    }
    Some(out)
}


#[cfg(test)]
mod tests {
    //! Expected lines come from cfn-lint 1.61.0 run on the same text.
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        super::w3005(&t, &mut out);
        out.iter().map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message)).collect()
    }

    const HEAD: &str = "Resources:\n  A:\n    Type: AWS::SNS::Topic\n  B:\n    Type: AWS::SNS::Topic\n  C:\n    Type: AWS::SNS::Topic\n  E:\n    Type: AWS::SNS::Topic\n";

    #[test]
    fn dependson_already_implied_by_ref_getatt_and_sub() {
        let y = format!("{HEAD}  D:\n    Type: AWS::SNS::Topic\n    DependsOn: [A, B, C, E, A]\n    Properties:\n      TopicName: !Ref A\n      DisplayName: !GetAtt B.TopicName\n      Subscription:\n        - Endpoint: !Sub \"${{C}}\"\n          Protocol: !Sub [\"${{E}}-${{x.y}}\", {{E: z}}]\n");
        assert_eq!(
            lint(&y),
            [
                "12:17:12:18:'A' dependency already enforced by a 'Ref' at 'Resources/D/Properties/TopicName'",
                "12:20:12:21:'B' dependency already enforced by a 'GetAtt' at 'Resources/D/Properties/DisplayName'",
                "12:23:12:24:'C' dependency already enforced by a 'Ref' at 'Resources/D/Properties/Subscription/0/Endpoint'",
                "12:29:12:30:'A' dependency already enforced by a 'Ref' at 'Resources/D/Properties/TopicName'",
            ]
        );
    }

    #[test]
    fn a_list_of_sub_variables_hides_the_name_and_parallel_edges_report_once_each() {
        let y = "Resources:\n  A:\n    Type: AWS::SNS::Topic\n  F:\n    Type: AWS::SNS::Topic\n    DependsOn: A\n    Properties:\n      TopicName: !Sub [\"${A}\", [A]]\n";
        assert!(lint(y).is_empty());
        let j = "{\"Resources\":{\"A\":{\"Type\":\"AWS::SNS::Topic\"},\"F\":{\"Type\":\"AWS::SNS::Topic\",\"DependsOn\":\"A\",\"Properties\":{\"TopicName\":{\"Fn::Join\":[\"\",[{\"Ref\":\"A\"},{\"Fn::GetAtt\":[\"A\",\"TopicName\"]}]]}}}}}";
        assert_eq!(
            lint(j),
            [
                "1:76:1:87:'A' dependency already enforced by a 'Ref' at 'Resources/F/Properties/TopicName/Fn::Join/1/0'",
                "1:76:1:87:'A' dependency already enforced by a 'GetAtt' at 'Resources/F/Properties/TopicName/Fn::Join/1/1'",
            ]
        );
    }

    #[test]
    fn a_sam_template_is_linted_as_written() {
        let y = "Transform: AWS::Serverless-2016-10-31\nResources:\n  A:\n    Type: AWS::SNS::Topic\n  F:\n    Type: AWS::SNS::Topic\n    DependsOn: A\n    Properties:\n      TopicName: !Ref A\n";
        assert_eq!(lint(y), ["7:5:7:14:'A' dependency already enforced by a 'Ref' at 'Resources/F/Properties/TopicName'"]);
    }

    fn cycles(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        super::e3004(&t, &mut out);
        out.iter().map(|f| format!("{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.message)).collect()
    }

    #[test]
    fn circular_dependencies_are_every_edge_of_a_cycle() {
        // one-letter names Y and N stay strings in cfn-lint, so they are resources, not booleans
        let y = "Resources:\n  X:\n    Type: AWS::SNS::Topic\n    DependsOn: Y\n  Y:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: !Ref Z\n  Z:\n    Type: AWS::SNS::Topic\n    DependsOn: [Y, W]\n    Properties:\n      DisplayName: !GetAtt Y.TopicName\n  W:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: !Sub \"${W}${Z}\"\n";
        assert_eq!(
            cycles(y),
            [
                // cfn-lint 1.64: every edge of the component on a cycle, sorted by (source, target)
                "14:3:14:4:Circular Dependencies for resource W. Circular dependency with [W]",
                "14:3:14:4:Circular Dependencies for resource W. Circular dependency with [Z]",
                "5:3:5:4:Circular Dependencies for resource Y. Circular dependency with [Z]",
                "9:3:9:4:Circular Dependencies for resource Z. Circular dependency with [W]",
                "9:3:9:4:Circular Dependencies for resource Z. Circular dependency with [Y]",
            ]
        );
        assert_eq!(lint(y), ["11:17:11:18:'Y' dependency already enforced by a 'GetAtt' at 'Resources/Z/Properties/DisplayName'"]);
    }
}
