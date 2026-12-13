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
    !(role_is_explicit || e.path.len() < 2 || e.path[0] != "Properties" || !props.contains(&e.path[1].as_str()))
}

/// E3004: resources that depend on each other in a circle (DependsOn, Ref, Fn::GetAtt or Fn::Sub).
pub fn e3004(t: &Node, out: &mut Vec<Finding>) {
    let Some(graph) = Graph::build(t) else { return };
    let resources = t.get("Resources").map(Node::entries).unwrap_or_default();
    let starts: Vec<&str> = resources.iter().filter_map(|(k, _)| kstr(k)).collect();
    // cfn-lint only reports edges between nodes it typed: a dict resource whose Type is a string, or missing
    // (`resourceVals.get("Type", "")`)
    let typed = |name: &str| t.get("Resources").and_then(|r| child(r, name)).is_some_and(|v| v.is_map() && v.get("Type").is_none_or(|ty| sval(ty).is_some()));
    let sam = resources.iter().any(|(_, v)| v.get("Type").and_then(Node::as_str).is_some_and(|ty| ty.starts_with("AWS::Serverless::")));
    for (from, to) in graph.cycles(&starts, &|e| !sam || sam_keeps(t, e)) {
        if typed(&from)
            && typed(&to)
            && !ignored_on(t, &from, "E3004")
            && let Some((key, _)) = resources.iter().rev().find(|(k, _)| kstr(k) == Some(&from))
        {
            let message = format!("Circular Dependencies for resource {from}. Circular dependency with [{to}]");
            out.push(Finding { path: Some(vec!["Resources".into(), from.as_str().into()]), parent: None, rule: "E3004", message, start: key.start, end: key.end });
        }
    }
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
    fn circular_dependencies_follow_networkx_find_cycle() {
        // one-letter names Y and N stay strings in cfn-lint, so they are resources, not booleans
        let y = "Resources:\n  X:\n    Type: AWS::SNS::Topic\n    DependsOn: Y\n  Y:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: !Ref Z\n  Z:\n    Type: AWS::SNS::Topic\n    DependsOn: [Y, W]\n    Properties:\n      DisplayName: !GetAtt Y.TopicName\n  W:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: !Sub \"${W}${Z}\"\n";
        assert_eq!(
            cycles(y),
            [
                "5:3:5:4:Circular Dependencies for resource Y. Circular dependency with [Z]",
                "9:3:9:4:Circular Dependencies for resource Z. Circular dependency with [Y]",
                "14:3:14:4:Circular Dependencies for resource W. Circular dependency with [W]",
            ]
        );
        assert_eq!(lint(y), ["11:17:11:18:'Y' dependency already enforced by a 'GetAtt' at 'Resources/Z/Properties/DisplayName'"]);
    }
}
