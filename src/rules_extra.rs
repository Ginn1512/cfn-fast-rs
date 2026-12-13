//! cfnrs's own checks, off unless `--extra-rules` is given, so that the output stays cfn-lint's byte for byte by
//! default. They report security and correctness mistakes cfn-lint 1.61.0 lets through. The ideas come from trying
//! AWS's cloudformation-validate on the same templates (docs/nghien-cuu/cfn-rs-dung-thu-doi-thu.md); the code and the
//! messages are this project's own. Ids use the 91xx block, which no cfn-lint rule uses, and follow cfn-lint's letter
//! for severity (`W` warning), so `--ignore-checks W91`, `Metadata: cfn-lint: config: ignore_checks` and the exit code
//! treat them as any other rule. Only literal values are judged: a value behind a function is left alone.
use crate::load::Node;
use crate::rules::{Finding, PathSeg};
use crate::schema::{Py, py};
use std::sync::atomic::{AtomicBool, Ordering};

static ON: AtomicBool = AtomicBool::new(false);

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Take `--extra-rules` out of the arguments (not past `--`) and switch the checks on.
pub fn take_flag(argv: &mut Vec<String>) {
    if strip(argv) {
        ON.store(true, Ordering::Relaxed);
    }
}

/// Remove every `--extra-rules` before `--`; whether there was one.
fn strip(argv: &mut Vec<String>) -> bool {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let before = argv.len();
    let mut i = 0;
    let mut seen = 0;
    argv.retain(|a| {
        let drop = i < end && a == "--extra-rules";
        i += 1;
        seen += usize::from(drop);
        !drop
    });
    seen > 0 && argv.len() < before
}

/// (id, short description, description, source url): what `--list-rules`, json and sarif show for them.
pub const RULES: [(&str, &str, &str, &str); 7] = [
    ("W9101", "Security group open to the internet on a sensitive port", "An ingress rule from 0.0.0.0/0 or ::/0 that reaches SSH, RDP, a database or every port", "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"),
    ("W9102", "Secret-looking parameter without NoEcho", "A parameter named like a password, secret, token or key that CloudFormation would show in plain text", "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/parameters-section-structure.html"),
    ("W9103", "RDS storage not encrypted", "An RDS DB instance or cluster whose StorageEncrypted is missing or false", "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html"),
    ("W9104", "RDS instance publicly accessible", "An RDS DB instance with PubliclyAccessible set to true", "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"),
    ("W9105", "IAM Allow with NotAction or NotResource", "A policy statement that allows everything except what it lists", "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html"),
    ("W9106", "Unknown key in Rules", "A rule or an assertion with a key CloudFormation does not know (often a typo of AssertDescription)", "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/rules-section-structure.html"),
    ("W9107", "Duplicate condition", "Two conditions with the same definition", "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/conditions-section-structure.html"),
];

/// Every check; its findings, in the order of their place in the template, are added to `out` with their path and
/// the position of the key they are about.
pub fn run(t: &Node, all: &mut Vec<Finding>) {
    let mut found = Vec::new();
    checks(t, &mut found);
    found.sort_by_key(|f| (f.start.line, f.start.col));
    all.append(&mut found);
}

fn checks(t: &Node, out: &mut Vec<Finding>) {
    let resources: Vec<(&Node, &Node, &str)> = t
        .get("Resources")
        .filter(|r| r.is_map())
        .map(|r| r.entries().iter().filter_map(|(k, v)| str_of(v.get("Type")?).map(|ty| (k, v, ty))).collect())
        .unwrap_or_default();
    for &(name, r, ty) in &resources {
        let Some((pk, props)) = entry(r, "Properties").filter(|(_, p)| p.is_map()) else { continue };
        let base = || vec![PathSeg::from("Resources"), crate::rules::seg_key(name), PathSeg::from("Properties")];
        match ty {
            "AWS::EC2::SecurityGroup" => {
                if let Some((ik, list)) = entry(props, "SecurityGroupIngress").filter(|(_, l)| l.is_seq()) {
                    for (i, rule) in list.items().iter().enumerate() {
                        let mut path = base();
                        path.extend([crate::rules::seg_key(ik), PathSeg::from(i)]);
                        w9101(rule, path, out);
                    }
                }
            }
            "AWS::EC2::SecurityGroupIngress" => w9101(props, base(), out),
            "AWS::RDS::DBInstance" | "AWS::RDS::DBCluster" => {
                w9103(ty, name, pk, props, base(), out);
                if ty == "AWS::RDS::DBInstance"
                    && let Some((k, v)) = entry(props, "PubliclyAccessible")
                    && boolean(v) == Some(true)
                {
                    let mut path = base();
                    path.push(crate::rules::seg_key(k));
                    push(out, "W9104", format!("RDS DB instance {} is reachable from the internet (PubliclyAccessible: true); keep it in private subnets", repr(name)), k, path);
                }
            }
            _ => {}
        }
        w9105(props, &mut base(), out);
    }
    w9102(t, out);
    w9106(t, out);
    w9107(t, out);
}

fn push(out: &mut Vec<Finding>, rule: &'static str, message: String, at: &Node, path: Vec<PathSeg>) {
    out.push(Finding { path: Some(path), parent: None, rule, message, start: at.start, end: at.end });
}

/// The last entry of a mapping under the string key `key` (Python's dict keeps the last of a repeated key).
fn entry<'a>(n: &'a Node, key: &str) -> Option<(&'a Node, &'a Node)> {
    n.entries().iter().rev().find(|(k, _)| str_of(k) == Some(key)).map(|(k, v)| (k, v))
}

fn str_of(n: &Node) -> Option<&str> {
    matches!(py(n), Py::Str(_)).then(|| n.as_str()).flatten()
}

fn repr(n: &Node) -> String {
    py(n).repr()
}

/// A literal integer (or a string of one, as CloudFormation takes ports).
fn int(n: &Node) -> Option<i64> {
    match py(n) {
        Py::Int(i) => i64::try_from(i).ok(),
        Py::Str(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A literal boolean (or the strings CloudFormation reads as one).
fn boolean(n: &Node) -> Option<bool> {
    match py(n) {
        Py::Bool(b) => Some(b),
        Py::Str(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Py::Str(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

const SENSITIVE: [(i64, &str); 19] = [
    (20, "FTP data"), (21, "FTP"), (22, "SSH"), (23, "Telnet"), (135, "MS RPC"), (139, "NetBIOS"), (445, "SMB"), (1433, "SQL Server"),
    (1521, "Oracle"), (2049, "NFS"), (3306, "MySQL"), (3389, "RDP"), (5432, "PostgreSQL"), (5601, "Kibana"), (5900, "VNC"),
    (6379, "Redis"), (9200, "Elasticsearch"), (11211, "Memcached"), (27017, "MongoDB"),
];

/// W9101: one ingress rule (a mapping) from the whole internet to a sensitive port or to every port.
fn w9101(rule: &Node, mut path: Vec<PathSeg>, out: &mut Vec<Finding>) {
    if !rule.is_map() {
        return;
    }
    let Some((ck, cidr)) = [("CidrIp", "0.0.0.0/0"), ("CidrIpv6", "::/0")]
        .iter()
        .find_map(|(k, open)| entry(rule, k).filter(|(_, v)| str_of(v) == Some(open)).map(|(k, _)| (k, *open)))
    else {
        return;
    };
    let Some(proto) = entry(rule, "IpProtocol").map(|(_, v)| v) else { return };
    let proto = match py(proto) {
        Py::Int(i) => i.to_string(),
        Py::Str(s) => s.to_ascii_lowercase(),
        _ => return,
    };
    path.push(crate::rules::seg_key(ck));
    if proto == "-1" {
        push(out, "W9101", format!("Ingress from {cidr} allows every protocol and port; allow only the ports the service needs from known ranges"), ck, path);
        return;
    }
    if !matches!(proto.as_str(), "tcp" | "udp" | "6" | "17") {
        return;
    }
    let (Some(from), Some(to)) = (entry(rule, "FromPort").and_then(|(_, v)| int(v)), entry(rule, "ToPort").and_then(|(_, v)| int(v))) else { return };
    let (from, to) = if from == -1 && to == -1 { (0, 65535) } else { (from, to) };
    let hit: Vec<String> = SENSITIVE.iter().filter(|(p, _)| from <= *p && *p <= to).map(|(p, n)| format!("{p} ({n})")).collect();
    if hit.is_empty() {
        return;
    }
    let what = if from == to { format!("port {}", hit[0]) } else if hit.len() <= 3 { format!("ports {from}-{to}, including {}", hit.join(", ")) } else { format!("ports {from}-{to}, including {} and {} more", hit[..3].join(", "), hit.len() - 3) };
    push(out, "W9101", format!("Ingress from {cidr} opens {what} to the internet; restrict the source range"), ck, path);
}

/// W9102: a `String` parameter named like a secret, without `NoEcho: true`.
fn w9102(t: &Node, out: &mut Vec<Finding>) {
    const SECRET: [&str; 9] = ["password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "privatekey", "private_key"];
    // names that only point at a secret (its ARN, name, path, length...) are not one
    const POINTER: [&str; 18] = ["arn", "name", "id", "url", "uri", "path", "length", "version", "type", "prefix", "enabled", "policy", "parameter", "ssm", "rotation", "count", "format", "header"];
    let Some((sk, params)) = entry(t, "Parameters").filter(|(_, p)| p.is_map()) else { return };
    for (k, v) in params.entries() {
        let Some(name) = str_of(k) else { continue };
        let lower = name.to_ascii_lowercase();
        // ... nor are those of the key or the store that holds it (`SecretsManagerDomainCredentialsSecretsKMSKey`, a
        // KMS key id: AWS sample templates, 09/12)
        let store = ["kms", "secretsmanager", "ssm"].iter().any(|w| lower.contains(w));
        if !SECRET.iter().any(|s| lower.contains(s)) || store || POINTER.iter().any(|p| lower.ends_with(p)) || !v.is_map() {
            continue;
        }
        if entry(v, "Type").and_then(|(_, t)| str_of(t)) != Some("String") || entry(v, "NoEcho").and_then(|(_, n)| boolean(n)) == Some(true) {
            continue;
        }
        let path = vec![crate::rules::seg_key(sk), crate::rules::seg_key(k)];
        push(out, "W9102", format!("Parameter {} looks like a secret but has no NoEcho: true, so its value shows in the console and API; set NoEcho or use a dynamic reference to Secrets Manager", repr(k)), k, path);
    }
}

/// W9103: RDS storage left unencrypted. Instances that take their storage from elsewhere (an Aurora cluster, a
/// snapshot, a source instance) and Aurora Serverless v1 clusters (always encrypted) are not judged.
fn w9103(ty: &str, name: &Node, pk: &Node, props: &Node, mut path: Vec<PathSeg>, out: &mut Vec<Finding>) {
    let elsewhere: &[&str] = if ty == "AWS::RDS::DBInstance" {
        &["DBClusterIdentifier", "SourceDBInstanceIdentifier", "SourceDBClusterIdentifier", "DBSnapshotIdentifier", "SourceDbiResourceId"]
    } else {
        &["SnapshotIdentifier", "SourceDBClusterIdentifier", "GlobalClusterIdentifier"]
    };
    if elsewhere.iter().any(|k| entry(props, k).is_some()) {
        return;
    }
    let engine = entry(props, "Engine").and_then(|(_, e)| str_of(e)).unwrap_or("");
    if ty == "AWS::RDS::DBInstance" && engine.starts_with("aurora") || entry(props, "EngineMode").and_then(|(_, m)| str_of(m)) == Some("serverless") {
        return;
    }
    let kind = if ty == "AWS::RDS::DBInstance" { "DB instance" } else { "DB cluster" };
    match entry(props, "StorageEncrypted") {
        Some((k, v)) if boolean(v) == Some(false) => {
            path.push(crate::rules::seg_key(k));
            push(out, "W9103", format!("RDS {kind} {} stores data unencrypted (StorageEncrypted: false)", repr(name)), k, path);
        }
        None => {
            push(out, "W9103", format!("RDS {kind} {} stores data unencrypted: StorageEncrypted defaults to false; set it to true", repr(name)), pk, path);
        }
        _ => {}
    }
}

/// W9105: `Effect: Allow` beside `NotAction` or `NotResource` in any policy statement under a resource's properties.
fn w9105(n: &Node, path: &mut Vec<PathSeg>, out: &mut Vec<Finding>) {
    for (k, v) in n.entries() {
        path.push(crate::rules::seg_key(k));
        if str_of(k) == Some("Statement") {
            let statements: Vec<(Option<usize>, &Node)> = if v.is_seq() { v.items().iter().enumerate().map(|(i, s)| (Some(i), s)).collect() } else { vec![(None, v)] };
            for (i, s) in statements {
                if !s.is_map() || entry(s, "Effect").and_then(|(_, e)| str_of(e)) != Some("Allow") {
                    continue;
                }
                for not in ["NotAction", "NotResource"] {
                    if let Some((nk, _)) = entry(s, not) {
                        let mut p = path.clone();
                        p.extend(i.map(PathSeg::from));
                        p.push(crate::rules::seg_key(nk));
                        let what = if not == "NotAction" { "every action" } else { "every resource" };
                        push(out, "W9105", format!("Allow with {not} grants {what} except the ones listed, including any added to AWS later; list what is allowed instead"), nk, p);
                    }
                }
            }
        } else {
            w9105(v, path, out);
        }
        path.pop();
    }
    for (i, item) in n.items().iter().enumerate() {
        path.push(PathSeg::from(i));
        w9105(item, path, out);
        path.pop();
    }
}

/// The closest of `known` to `key` within two edits, for a "did you mean".
fn closest<'a>(key: &str, known: &[&'a str]) -> Option<&'a str> {
    fn dist(a: &str, b: &str) -> usize {
        let (a, b): (Vec<char>, Vec<char>) = (a.to_ascii_lowercase().chars().collect(), b.to_ascii_lowercase().chars().collect());
        let mut row: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.iter().enumerate() {
            let mut prev = row[0];
            row[0] = i + 1;
            for (j, cb) in b.iter().enumerate() {
                let cur = row[j + 1];
                row[j + 1] = (prev + usize::from(ca != cb)).min(row[j] + 1).min(cur + 1);
                prev = cur;
            }
        }
        row[b.len()]
    }
    known.iter().map(|k| (dist(key, k), *k)).filter(|(d, _)| *d <= 2).min().map(|(_, k)| k)
}

/// W9106: keys of a rule other than `RuleCondition`, `Assertions`, and keys of an assertion other than `Assert`,
/// `AssertDescription` (cfn-lint's schema for them allows any key).
fn w9106(t: &Node, out: &mut Vec<Finding>) {
    let Some((rk, rules)) = entry(t, "Rules").filter(|(_, r)| r.is_map()) else { return };
    let report = |out: &mut Vec<Finding>, k: &Node, known: &[&str], what: &str, path: Vec<PathSeg>| {
        let Some(name) = str_of(k) else { return };
        if known.contains(&name) {
            return;
        }
        let hint = closest(name, known).map(|c| format!("; did you mean {}?", crate::load::py_repr(c))).unwrap_or_default();
        push(out, "W9106", format!("Unknown key {} in {what} (allowed: {}){hint}", repr(k), known.join(", ")), k, path);
    };
    for (name, rule) in rules.entries().iter().filter(|(_, r)| r.is_map()) {
        let base = vec![crate::rules::seg_key(rk), crate::rules::seg_key(name)];
        for (k, v) in rule.entries() {
            let mut path = base.clone();
            path.push(crate::rules::seg_key(k));
            report(out, k, &["RuleCondition", "Assertions"], "a rule", path.clone());
            if str_of(k) == Some("Assertions") && v.is_seq() {
                for (i, a) in v.items().iter().enumerate().filter(|(_, a)| a.is_map()) {
                    for (ak, _) in a.entries() {
                        let mut p = path.clone();
                        p.extend([PathSeg::from(i), crate::rules::seg_key(ak)]);
                        report(out, ak, &["Assert", "AssertDescription"], "an assertion", p);
                    }
                }
            }
        }
    }
}

/// W9107: a condition defined exactly as an earlier one (the two sides of `Fn::Equals` in either order).
fn w9107(t: &Node, out: &mut Vec<Finding>) {
    fn canon(n: &Node) -> String {
        match &n.kind {
            crate::load::Kind::Map(m) => {
                let mut parts: Vec<String> = m.iter().map(|(k, v)| format!("{}:{}", py(k).repr(), canon(v))).collect();
                parts.sort();
                format!("{{{}}}", parts.join(","))
            }
            crate::load::Kind::Seq(items) => format!("[{}]", items.iter().map(canon).collect::<Vec<_>>().join(",")),
            _ => py(n).repr(),
        }
    }
    fn key(n: &Node) -> String {
        match n.entries() {
            [(k, v)] if str_of(k) == Some("Fn::Equals") && v.items().len() == 2 => {
                let mut sides = [canon(&v.items()[0]), canon(&v.items()[1])];
                sides.sort();
                format!("Fn::Equals[{}]", sides.join(","))
            }
            _ => canon(n),
        }
    }
    let Some((ck, conditions)) = entry(t, "Conditions").filter(|(_, c)| c.is_map()) else { return };
    let mut seen: Vec<(String, &Node)> = Vec::new();
    for (k, v) in conditions.entries() {
        if str_of(k).is_none() || str_of(k).is_some_and(|s| s.starts_with("Fn::ForEach")) {
            continue;
        }
        let key = key(v);
        if let Some((_, first)) = seen.iter().find(|(s, _)| *s == key) {
            let path = vec![crate::rules::seg_key(ck), crate::rules::seg_key(k)];
            push(out, "W9107", format!("Condition {} has the same definition as {}; use one of them", repr(k), repr(first)), k, path);
        } else {
            seen.push((key, k));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        let mut out = Vec::new();
        run(&t, &mut out);
        out.iter().map(|f| format!("{}:{}:{}:{}", f.start.line, f.start.col, f.rule, f.message)).collect()
    }

    #[test]
    fn security_group_open_ports() {
        let y = "Resources:\n  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n      SecurityGroupIngress:\n        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}\n        - {IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}\n        - {IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: 10.0.0.0/8}\n        - {IpProtocol: '-1', CidrIpv6: '::/0'}\n        - {IpProtocol: tcp, FromPort: 0, ToPort: 65535, CidrIp: 0.0.0.0/0}\n        - {IpProtocol: tcp, FromPort: !Ref P, ToPort: 22, CidrIp: 0.0.0.0/0}\n  I:\n    Type: AWS::EC2::SecurityGroupIngress\n    Properties: {GroupId: x, IpProtocol: tcp, FromPort: '3306', ToPort: '3306', CidrIp: 0.0.0.0/0}\n";
        let got = lint(y);
        assert_eq!(got, [
            "7:55:W9101:Ingress from 0.0.0.0/0 opens port 22 (SSH) to the internet; restrict the source range",
            "10:30:W9101:Ingress from ::/0 allows every protocol and port; allow only the ports the service needs from known ranges",
            "11:57:W9101:Ingress from 0.0.0.0/0 opens ports 0-65535, including 20 (FTP data), 21 (FTP), 22 (SSH) and 16 more to the internet; restrict the source range",
            "15:81:W9101:Ingress from 0.0.0.0/0 opens port 3306 (MySQL) to the internet; restrict the source range",
        ]);
    }

    #[test]
    fn secret_parameters_rds_iam_rules_conditions() {
        let y = "Parameters:\n  DbPassword: {Type: String}\n  ApiToken: {Type: String, NoEcho: true}\n  SecretArn: {Type: String}\n  SecretsKMSKey: {Type: String}\n  MasterUserPasswordSsm: {Type: 'AWS::SSM::Parameter::Value<String>'}\nConditions:\n  A: !Equals [!Ref Env, prod]\n  B: !Equals [prod, !Ref Env]\n  C: !Equals [!Ref Env, dev]\nRules:\n  R:\n    Assertions:\n      - Assert: !Equals [a, a]\n        AssetDescription: typo\n    Foo: 1\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties: {Engine: mysql, PubliclyAccessible: true}\n  Db2:\n    Type: AWS::RDS::DBInstance\n    Properties: {Engine: aurora-mysql, DBClusterIdentifier: c}\n  Cl:\n    Type: AWS::RDS::DBCluster\n    Properties: {Engine: aurora-mysql, StorageEncrypted: false}\n  Role:\n    Type: AWS::IAM::Role\n    Properties:\n      AssumeRolePolicyDocument: {}\n      Policies:\n        - PolicyName: p\n          PolicyDocument:\n            Statement:\n              - {Effect: Allow, NotAction: 'iam:*', Resource: '*'}\n              - {Effect: Deny, NotAction: 'iam:*', Resource: '*'}\n";
        let got = lint(y);
        assert_eq!(got, [
            "2:3:W9102:Parameter 'DbPassword' looks like a secret but has no NoEcho: true, so its value shows in the console and API; set NoEcho or use a dynamic reference to Secrets Manager",
            "9:3:W9107:Condition 'B' has the same definition as 'A'; use one of them",
            "15:9:W9106:Unknown key 'AssetDescription' in an assertion (allowed: Assert, AssertDescription); did you mean 'AssertDescription'?",
            "16:5:W9106:Unknown key 'Foo' in a rule (allowed: RuleCondition, Assertions)",
            "20:5:W9103:RDS DB instance 'Db' stores data unencrypted: StorageEncrypted defaults to false; set it to true",
            "20:33:W9104:RDS DB instance 'Db' is reachable from the internet (PubliclyAccessible: true); keep it in private subnets",
            "26:40:W9103:RDS DB cluster 'Cl' stores data unencrypted (StorageEncrypted: false)",
            "35:33:W9105:Allow with NotAction grants every action except the ones listed, including any added to AWS later; list what is allowed instead",
        ]);
    }

    #[test]
    fn flag_is_taken_before_double_dash_only() {
        let mut a: Vec<String> = ["x", "--extra-rules", "--", "--extra-rules"].iter().map(|s| s.to_string()).collect();
        assert!(strip(&mut a));
        assert_eq!(a, ["x", "--", "--extra-rules"]);
        let mut b: Vec<String> = ["x", "--", "--extra-rules"].iter().map(|s| s.to_string()).collect();
        assert!(!strip(&mut b));
    }
}
