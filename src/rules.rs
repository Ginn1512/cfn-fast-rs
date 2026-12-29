//! Rules. Each one is a port of the cfn-lint rule with the same id, checked against cfn-lint's own output.
use crate::load::{Node, Pos};

/// One step of a finding's path (`Location.Path` of the json format): a string key or a number (ready-made JSON text).
#[derive(Clone, Debug, PartialEq)]
pub enum PathSeg {
    Key(String),
    Num(String),
    /// A key that is itself a YAML mapping or sequence.
    Arr(Vec<PathSeg>),
    Obj(Vec<(String, PathSeg)>),
}

impl From<&str> for PathSeg {
    fn from(s: &str) -> Self {
        PathSeg::Key(s.to_string())
    }
}

impl From<usize> for PathSeg {
    fn from(i: usize) -> Self {
        PathSeg::Num(i.to_string())
    }
}

/// The path step for a Python value (a mapping key or a list index of the template).
pub fn seg_of(p: &crate::schema::Py) -> PathSeg {
    use crate::schema::Py;
    match p {
        Py::Str(k) => PathSeg::Key(k.to_string()),
        Py::Int(i) => PathSeg::Num(i.to_string()),
        Py::BigInt(d) => PathSeg::Num(d.clone()),
        Py::Bool(b) => PathSeg::Num(b.to_string()),
        Py::None => PathSeg::Num("null".into()),
        Py::Float(_) => PathSeg::Num(p.repr()),
        Py::List(l) => PathSeg::Arr(l.iter().map(seg_of).collect()),
        Py::Dict(d) => PathSeg::Obj(d.iter().map(|(k, v)| (k.str(), seg_of(v))).collect()),
        other => PathSeg::Key(other.str()),
    }
}

/// The path step for a mapping key node.
pub fn seg_key(n: &Node) -> PathSeg {
    seg_of(&crate::schema::py(n))
}

impl Finding {
    pub fn with_path(mut self, path: Vec<PathSeg>) -> Self {
        self.path = Some(path);
        self
    }
}

pub struct Finding {
    /// `None` is `null` in json; the rules that cannot tell their path yet leave it so.
    pub path: Option<Vec<PathSeg>>,
    /// The parent match (a child of an `anyOf`, `oneOf`...): its rule text and line, from which json derives `ParentId`.
    pub parent: Option<(String, usize)>,
    pub rule: &'static str,
    pub message: String,
    pub start: Pos,
    pub end: Pos,
}

/// Rule ids this build implements.
pub const IMPLEMENTED: [&str; 63] = [
    "E0000", "E0001", "E1001", "E1005", "E3001", "E3002", "E3003", "E3004", "E3006", "E3008", "E3010", "E3011", "E3012", "E3014", "E3017", "E3018", "E3020", "E3021", "E3030", "E3031",
    "E3032", "E3033", "E3034", "E3037", "E3058", "E3065", "E7001", "W2001", "W3005", "W8001", "E2015", "W7001", "W3001", "E1020",
    "E1011", "E1701", "E1702", "E1015", "E1016", "E1017", "E1018", "E1019", "E1021", "E1022", "E1024",
    "E1010", "E1029", "E8001", "E8003", "E8004", "E8005", "E8006", "E8007", "E1028", "E1033", "E1040", "E1041", "E3028", "E3009", "E1030", "E1031", "E3040", "E1101",
];

/// Rules that are ported but not yet identical on every corpus. Off unless `CFNRS_UNPROVEN` is set, so that work on
/// them can be measured with the ledger without shipping them.
const UNPROVEN_PARTS: [&[&str]; 11] = [
    &crate::rules_e3601::UNPROVEN,
    &crate::rules_i2003::UNPROVEN,
    &crate::rules_fnval::UNPROVEN,
    &crate::rules_resources::UNPROVEN,
    &crate::rules_fn::UNPROVEN,
    &crate::fn_schema::UNPROVEN,
    crate::rules_misc::UNPROVEN,
    crate::rules_keyword::UNPROVEN,
    crate::rules_sections::UNPROVEN,
    crate::rules_policy::UNPROVEN,
    crate::rules_res2::UNPROVEN,
];
const fn unproven_len() -> usize {
    let (mut n, mut i) = (0, 0);
    while i < UNPROVEN_PARTS.len() {
        n += UNPROVEN_PARTS[i].len();
        i += 1;
    }
    n
}
pub const UNPROVEN: [&str; unproven_len()] = {
    const N: usize = unproven_len();
    let parts = UNPROVEN_PARTS;
    let mut all = [""; N];
    let (mut i, mut p, mut j) = (0, 0, 0);
    while i < N {
        while j >= parts[p].len() {
            p += 1;
            j = 0;
        }
        all[i] = parts[p][j];
        j += 1;
        i += 1;
    }
    all
};

pub fn unproven() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("CFNRS_UNPROVEN").is_some())
}

fn at_node(rule: &'static str, key: &Node, message: String) -> Finding {
    Finding { path: None, parent: None, rule, message, start: key.start, end: key.end }
}

/// Names inside `${...}` of a Fn::Sub string (cfn-lint's `get_sub_parameters`: the regex `\${[^!].*?}`).
fn sub_names(s: &str, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        let after = &rest[i + 2..];
        let first = after.chars().next();
        match (first, after.find('}')) {
            // Python's `.` does not cross a line break, so neither does a name
            (Some(c), Some(close)) if c != '!' && close >= c.len_utf8() && !after[..close].contains('\n') => {
                out.push(after[..close].trim().to_string());
                rest = &after[close + 1..];
            }
            _ => rest = after,
        }
    }
}

/// A key of a top-level section as cfn-lint names and locates it. A key that is not a string (`123:`, `Yes:`) keeps
/// its Python value in the message and, having no position of its own, is reported at the section's key.
pub(crate) fn named(section: &(Node, Node)) -> impl Iterator<Item = (String, String, &Node, &Node)> {
    section.1.entries().iter().filter_map(move |entry| {
        let key = &entry.0;
        let id = key.py_key()?;
        let (name, at) = match key.as_str() {
            // (nor has the key a tag makes: `Conditions: !Not "C1"`)
            Some(text) => (text.to_string(), if crate::schema::key_position(entry).is_some() { key } else { &section.0 }),
            None => (crate::load::py_str(key), &section.0),
        };
        Some((id, name, at, key))
    })
}

/// W2001: a parameter that nothing refers to.
pub fn w2001(t: &Node, out: &mut Vec<Finding>) {
    if t.get("Transform").is_some_and(|x| !(x.is_seq() && x.items().is_empty())) {
        return; // a transform can use parameters in ways the template does not show
    }
    let (mut refs, mut subs) = (Vec::new(), Vec::new());
    t.deep("Ref", &mut refs);
    t.deep("Fn::Sub", &mut subs);
    // `subtree[-1][0]` of an empty `Fn::Sub: []` raises before any parameter is looked at: one E0002, no W2001
    if subs.iter().any(|s| s.is_seq() && s.items().is_empty()) {
        out.push(crate::rules_solo::raised("W2001", "list index out of range".into()));
        return;
    }
    let mut used: Vec<String> = refs.iter().filter_map(|r| r.py_key()).collect();
    for s in subs {
        if let Some(text) = s.as_str().or_else(|| s.items().first().and_then(Node::as_str)) {
            let mut names = Vec::new();
            sub_names(text, &mut names);
            used.extend(names.into_iter().map(|n| format!("s:{n}")));
        }
    }
    let Some(section) = t.entry("Parameters") else { return };
    for (id, name, at, key) in named(section) {
        if !used.contains(&id) {
            out.push(at_node("W2001", at, format!("Parameter {name} not used.")).with_path(vec!["Parameters".into(), seg_key(key)]));
        }
    }
}

/// W8001: a condition that nothing refers to. `pre` is the template as written (cfn-lint reads the `Fn::If` of the
/// template before a transform), `t` the template the rules run on.
pub fn w8001(pre: &Node, t: &Node, out: &mut Vec<Finding>) {
    let Some(section) = t.entry("Conditions").filter(|c| !c.1.entries().is_empty()) else { return };
    if crate::rules_raise::w8001_raise(pre, t).is_some() {
        return; // the original raises (E0002) and reports nothing
    }
    let conditions = &section.1;
    let mut used: Vec<String> = Vec::new();
    let mut ifs = Vec::new();
    pre.deep("Fn::If", &mut ifs);
    for i in ifs {
        used.extend(i.items().first().and_then(Node::py_key).or_else(|| i.py_key()));
    }
    let mut inner = Vec::new();
    conditions.deep("Condition", &mut inner);
    used.extend(inner.iter().filter_map(|c| c.as_str()).map(|c| format!("s:{c}")));
    for name in ["Resources", "Outputs"] {
        for (_, v) in t.get(name).map(Node::entries).unwrap_or_default() {
            if name == "Outputs" || v.get("Type").is_some() {
                used.extend(v.get("Condition").and_then(Node::py_key));
            }
        }
    }
    for (id, name, at, key) in named(section) {
        if !used.contains(&id) {
            out.push(at_node("W8001", at, format!("Condition {name} not used")).with_path(vec!["Conditions".into(), seg_key(key)]));
        }
    }
}

/// The findings of a template that its own `Metadata: cfn-lint: config` leaves on.
#[allow(dead_code)]
pub fn run(template: &Node) -> Vec<Finding> {
    run_with(template, &|r| crate::rules_schema::enabled(template, r))
}

/// The findings the caller's filter keeps (the command line overrides the template's own configuration).
pub fn run_with(template: &Node, keep: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    run_file(template, None, keep)
}

/// [`run_with`] for the template read from `file` (`None`: standard input); rules that read the neighbouring files need it.
pub fn run_file(template: &Node, file: Option<&str>, keep: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if template.is_map() {
        // cfn-lint's order: fold SAM Globals into the resources as written, then expand AWS::LanguageExtensions (so a
        // resource that Fn::ForEach creates gets no Globals); when the expansion fails E0001 is all it reports
        let sam = template.get("Transform").is_some_and(|x| x.items().iter().chain(Some(x)).any(|n| n.as_str() == Some("AWS::Serverless-2016-10-31")));
        let merged;
        let base = if sam {
            merged = crate::graph::merge_globals(template);
            &merged
        } else {
            template
        };
        // cfn-lint reads the conditions, which sorts them, before a transform and again after one
        let (sorted, again, expanded);
        let mut t = base;
        if let Some(n) = crate::rules_fn::sort_equals(t) {
            sorted = n;
            t = &sorted;
        }
        let mut random = Vec::new();
        if crate::transform::applies(t) {
            match crate::transform::apply_named(t) {
                Ok((n, names)) => {
                    expanded = n;
                    random = names;
                    t = &expanded;
                }
                Err(f) => return vec![Finding { path: None, parent: None, rule: "E0001", message: f.message, start: f.start, end: f.end }],
            }
        }
        if template.get("Transform").is_some_and(|x| !(x.is_seq() && x.items().is_empty()))
            && let Some(n) = crate::rules_fn::sort_equals(t)
        {
            again = n;
            t = &again;
        }
        w2001(template, &mut out);
        crate::rules_graph::w3005(t, &mut out);
        // E3004 reads the condition solvers, prepared by the walk below: its lines are put back here afterwards
        let e3004_at = out.len();
        w8001(template, t, &mut out);
        let walk_start = out.len();
        crate::rules_schema::run(t, &mut out);
        crate::rules_fn::run(template, t, &mut out, walk_start);
        crate::rules_keyword::w2533(t, &mut out);
        crate::rules_misc::run(template, t, &mut out);
        crate::rules_nested::run(file, t, &mut out);
        crate::rules_sections::run(template, t, &mut out);
        crate::rules_res2::run(template, t, &mut out);
        crate::rules_fnval::run(t, &mut out);
        crate::rules_e3019::run(t, &mut out);
        crate::rules_fnval::yaml(template, t, &mut out);
        let mut cycles = Vec::new();
        crate::rules_graph::e3004(t, &mut cycles);
        let walk_start = walk_start + cycles.len();
        out.splice(e3004_at..e3004_at, cycles);
        let ig = out.len();
        crate::rules_bulk2::ignore_globals(template, &mut out);
        // E3724's own `match` runs when cfn-lint reaches the rule, its `Globals` keyword inside E1001's walk: E1001 is the
        // last rule loaded on Linux (osmode::LINUX), so there the `IgnoreGlobals` lines come first (Linux lot 3002 lo/001375);
        // on macOS too (E1001 loads after E3724 there)
        if crate::osmode::e1001_after_e3724() && ig < out.len() {
            let moved: Vec<Finding> = out.drain(ig..).collect();
            let at = walk_start.min(out.len());
            out.splice(at..at, moved);
        }
        crate::rules_76::run(template, t, file, &mut out);
        // cfnrs's own checks (`--extra-rules`, off by default)
        if crate::rules_extra::on() {
            crate::rules_extra::run(t, &mut out);
        }
        // the template's own `Metadata: cfn-lint: config` (ignore_checks, include_checks)
        // (an always-true `Fn::Equals` below `Condition` is W8003 under the id E8007: gone when either is off)
        let w8003 = keep("W8003");
        out.retain(|f| keep(f.rule) && (w8003 || f.rule != "E8007" || !f.message.contains("] will always return ")) && !random.iter().any(|n| f.message.contains(n.as_str())));
        // `runner._dedup`: the same match twice (two `${VPC...}` of one `Fn::Sub` for W3005) is printed once
        let mut seen = std::collections::HashSet::new();
        out.retain(|f| seen.insert((f.rule, f.message.clone(), f.start.line, f.start.col, f.end.line, f.end.col, f.parent.clone())));
        crate::osmode::order_e0002(&mut out);
    }
    // cfnrs's own fix suggestions (`--hints`, off by default)
    if crate::hints::on() {
        crate::hints::apply(&mut out, template);
    }
    out
}

#[cfg(test)]
mod tests {
    //! Every expected line below was produced by cfn-lint 1.61.0 on the same text.
    use super::*;
    use crate::load::load;

    fn lint(text: &str) -> Vec<String> {
        let t = load(text).ok().flatten().unwrap();
        run(&t).iter().filter(|f| !matches!(f.rule, "E1001" | "E1005" | "E7001") && !crate::rules_resources::PROVEN.contains(&f.rule) && !crate::rules_keyword::PROVEN.contains(&f.rule) && !crate::rules_fnval::PROVEN.contains(&f.rule)).map(|f| format!("{}:{}:{}:{}:{}:{}", f.start.line, f.start.col, f.end.line, f.end.col, f.rule, f.message)).collect()
    }

    #[test]
    fn unused_parameter_and_condition_with_cfn_lint_positions() {
        let y = "Parameters:\n  Used:\n    Type: String\n  ViaSub:\n    Type: String\n  Lost:\n    Type: String\n\
Conditions:\n  IsProd: !Equals [!Ref Used, prod]\n  Orphan: !Equals [a, b]\n\
Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Condition: IsProd\n    Properties:\n      BucketName: !Sub \"${ViaSub}-x\"\n";
        assert_eq!(lint(y), ["6:3:6:7:W2001:Parameter Lost not used.", "10:3:10:9:W8001:Condition Orphan not used"]);
    }

    #[test]
    fn json_keys_are_reported_with_their_quotes() {
        let j = "{\n  \"Parameters\": {\n    \"VPN\": {\"Type\": \"String\"}\n  },\n  \"Resources\": {}\n}\n";
        assert_eq!(lint(j), ["3:5:3:10:W2001:Parameter VPN not used."]);
    }

    #[test]
    fn a_transform_silences_w2001_and_language_extensions_do_not_silence_w8001() {
        let y = "Transform: AWS::Serverless-2016-10-31\nParameters:\n  Lost:\n    Type: String\nConditions:\n  Orphan: !Equals [a, b]\n";
        assert_eq!(lint(y), ["6:3:6:9:W8001:Condition Orphan not used"]);
        // cfn-lint 1.61.0: W2001 silent, W8001 reported on the expanded template
        let y = "Transform: [AWS::LanguageExtensions]\nParameters:\n  Lost:\n    Type: String\nConditions:\n  Orphan: !Equals [a, b]\n";
        assert_eq!(lint(y), ["6:3:6:9:W8001:Condition Orphan not used"]);
    }

    const TWO: &str = "  A:\n    Type: AWS::SNS::Topic\n  F:\n    Type: AWS::SNS::Topic\n    DependsOn: A\n    Properties:\n      TopicName: !Ref A\n";

    #[test]
    fn graph_rules_run_on_a_template_with_an_unknown_macro_but_honour_ignore_checks() {
        let macro_t = format!("Transform: MyMacro\nResources:\n{TWO}");
        assert_eq!(lint(&macro_t), ["7:5:7:14:W3005:'A' dependency already enforced by a 'Ref' at 'Resources/F/Properties/TopicName'"]);
        let top = format!("Metadata:\n  cfn-lint:\n    config:\n      ignore_checks: [W3]\nResources:\n{TWO}");
        assert!(lint(&top).is_empty());
        let res = "Resources:\n  A:\n    Type: AWS::SNS::Topic\n  F:\n    Type: AWS::SNS::Topic\n    DependsOn: A\n    Metadata:\n      cfn-lint:\n        config:\n          ignore_checks: [W3005]\n    Properties:\n      TopicName: !Ref A\n";
        assert!(lint(res).is_empty());
    }

    #[test]
    fn sam_globals_count_and_sam_event_edges_do_not_make_cycles() {
        let g = "Transform: AWS::Serverless-2016-10-31\nGlobals:\n  Function:\n    Environment:\n      Variables:\n        T: !Ref Topic\nResources:\n  Topic:\n    Type: AWS::SNS::Topic\n  Fn:\n    Type: AWS::Serverless::Function\n    DependsOn: Topic\n";
        assert_eq!(lint(g), ["12:5:12:14:W3005:'Topic' dependency already enforced by a 'Ref' at 'Resources/Fn/Properties/Environment/Variables/T'"]);
    }

    #[test]
    fn sam_globals_are_folded_in_before_foreach_expands() {
        // with both transforms the Globals reach a resource that is written out...
        let y = "Transform: [AWS::LanguageExtensions, AWS::Serverless-2016-10-31]\nGlobals:\n  Function:\n    Environment:\n      Variables:\n        T: !Ref Table\n\
Resources:\n  Table:\n    Type: AWS::Serverless::SimpleTable\n  Fn:\n    Type: AWS::Serverless::Function\n    DependsOn: Table\n    Properties:\n      Handler: a.b\n";
        assert_eq!(lint(y), ["12:5:12:14:W3005:'Table' dependency already enforced by a 'Ref' at 'Resources/Fn/Properties/Environment/Variables/T'"]);
        // ...but not one that Fn::ForEach creates afterwards
        let y = "Transform: [AWS::LanguageExtensions, AWS::Serverless-2016-10-31]\nGlobals:\n  Function:\n    Environment:\n      Variables:\n        T: !Ref Table\n\
Resources:\n  Table:\n    Type: AWS::Serverless::SimpleTable\n  Fn::ForEach::Fns:\n    - Name\n    - [A]\n    - Fn${Name}:\n        Type: AWS::Serverless::Function\n        DependsOn: [Table]\n        Properties:\n          Handler: a.b\n";
        assert!(lint(y).is_empty());
    }

    #[test]
    fn a_dependency_target_is_any_truthy_resource_value() {
        // cfn-lint tests the resource's value, not its shape: a string or a list is a target, `{}`, 0 and null are not
        let y = "Resources:\n  S: \"x\"\n  E: {}\n  Z: 0\n  L: [a]\n  N: ~\n  T:\n    Type: AWS::SNS::Topic\n    DependsOn: [S, E, Z, L, N]\n    Properties:\n      TopicName: !Ref S\n      DisplayName: !Sub \"${E}${Z}${L}${N}\"\n";
        // (cfn-lint 1.61.0 on snip19/dep1.yaml)
        let refs = "['T', 'AWS::AccountId', 'AWS::NoValue', 'AWS::NotificationARNs', 'AWS::Partition', 'AWS::Region', 'AWS::StackId', 'AWS::StackName', 'AWS::URLSuffix']";
        let mut want = vec![
            "9:17:9:18:W3005:'S' dependency already enforced by a 'Ref' at 'Resources/T/Properties/TopicName'".to_string(),
            "9:26:9:27:W3005:'L' dependency already enforced by a 'Ref' at 'Resources/T/Properties/DisplayName'".into(),
        ];
        // E3005 names only the resources cfn-lint's context keeps (a mapping with a string Type): none here
        want.extend(["S", "E", "Z", "L", "N"].iter().zip([17, 20, 23, 26, 29]).map(|(n, c)| format!("9:{c}:9:{}:E3005:'{n}' is not one of []", c + 1)));
        want.extend(["E", "Z", "L", "N"].map(|n| format!("12:7:12:18:E1019:'{n}' is not one of {refs}")));
        want.push(format!("11:7:11:16:E1020:'S' is not one of {refs}"));
        // the same run also prints these two (cfn-lint 1.61.0 again): a resource that is not a mapping breaks both rules
        want.push("1:1:1:2:E0002:Unknown exception while processing rule E1029: \"'str_node' object has no attribute 'get'\"".into());
        want.push("1:1:1:2:E0002:Unknown exception while processing rule W1001: \"'type'\"".into());
        // the two E0002 lines follow the order cfn-lint loads its rules in, which is the filesystem's (`osmode`): the
        // order above is Linux's; elsewhere only the set is checked here
        let mut got = lint(y);
        if !cfg!(target_os = "linux") {
            got.sort();
            want.sort();
        }
        assert_eq!(got, want);
    }

    #[test]
    fn a_single_brace_in_a_name_or_type_leaves_no_graph() {
        // cfn-lint builds node labels with `str.format`; a lone brace raises there and the graph rules stay silent
        let tail = "  C:\n    Type: AWS::SNS::Topic\n    DependsOn: A\n    Properties:\n      TopicName: !Ref A\n";
        let y = format!("Resources:\n  A:\n    Type: AWS::SNS::Topic\n  B:\n    Type: \"${{AWS::Region}}\"\n{tail}");
        // E1029 (proven since branch 30) is not a graph rule: cfn-lint 1.61.0 reports it (snip30/b1.yaml)
        assert_eq!(lint(&y), ["5:5:5:9:E1029:Found an embedded parameter \"${AWS::Region}\" outside of an \"Fn::Sub\" at Resources/B/Type"]);
        let y = format!("Parameters:\n  \"P{{}}\":\n    Type: String\nResources:\n  A:\n    Type: AWS::SNS::Topic\n{tail}      DisplayName: !Ref \"P{{}}\"\n");
        assert!(lint(&y).is_empty());
        // doubled braces are an escape, not an error
        let y = format!("Outputs:\n  \"O{{{{x}}}}\":\n    Value: 1\nResources:\n  A:\n    Type: AWS::SNS::Topic\n{tail}");
        // the output name itself is E6001's to report (cfn-lint 1.61.0, snip41/brace.yaml)
        assert_eq!(
            lint(&y),
            [
                "9:5:9:14:W3005:'A' dependency already enforced by a 'Ref' at 'Resources/C/Properties/TopicName'",
                "2:3:2:11:E6001:'O{{x}}' does not match any of the regexes: '^[a-zA-Z0-9]+$'"
            ]
        );
    }

    #[test]
    fn a_parameters_section_that_is_not_a_mapping_fails_the_transform_like_cfn_lint() {
        let y = "Transform: AWS::LanguageExtensions\nParameters: abc\nResources:\n  Fn::ForEach::T:\n    - N\n    - !Ref L\n    - \"T${N}\":\n        Type: AWS::SNS::Topic\n";
        assert_eq!(lint(y), ["1:1:1:2:E0001:Error transforming template: 'str_node' object has no attribute 'get'"]);
    }

    fn e0000(text: &str) -> Vec<String> {
        let p = load(text).err().unwrap_or_default();
        p.iter().map(|x| format!("{}:{}:{}:{}:{}", x.start.line, x.start.col, x.end.line, x.end.col, x.message)).collect()
    }

    #[test]
    fn templates_that_do_not_load_are_reported_like_cfn_lint() {
        assert_eq!(e0000("just a string\n"), ["1:1:1:2:Template needs to be an object."]);
        assert_eq!(
            e0000("Resources:\n  A: 1\n  B: 2\n  A: 3\n  A: 4\n"),
            ["2:3:2:4:Duplicate found 'A' (line 2)", "4:3:4:4:Duplicate found 'A' (line 4)", "5:3:5:4:Duplicate found 'A' (line 5)"]
        );
        assert_eq!(e0000("Resources:\n  A: [1, 2\n  B: 3\n"), ["3:4:3:5:did not find expected ',' or ']'"]);
        assert_eq!(e0000("Resources:\n  ~: 1\n"), ["2:3:2:4:Null key '~' not supported (line 2)"]);
        assert_eq!(e0000("A: [ !ImportValue Fn::Sub: x ]\n"), ["1:6:1:7:Unhashable type \"{'Fn::ImportValue': 'Fn::Sub'}\" (line 1)"]);
        assert!(e0000("Resources: {}\n").is_empty());
        assert_eq!(
            e0000("Resources: {}\n---\nA: 1\n"),
            ["1:1:1:1:Template could not be parsed: expected a single document in the stream\n  in \"<unicode string>\", line 1, column 1\nbut found another document\n  in \"<unicode string>\", line 2, column 1"]
        );
    }

    #[test]
    fn alias_amplification_is_rejected_quickly() {
        let mut y = String::from("Resources:\n  D:\n    Type: X\n    Metadata:\n      l0: &l0 [x, x]\n");
        for i in 1..=24 {
            y.push_str(&format!("      l{i}: &l{i} [*l{}, *l{}]\n", i - 1, i - 1));
        }
        let started = std::time::Instant::now();
        let p = e0000(&y);
        assert_eq!(p.len(), 1);
        assert!(p[0].starts_with("1:1:1:1:Template resolves to more than 250000 nodes"));
        // 12/12: 2 s tripped under load (lab loop + pytest -n4 share 4 cores); alone 0.06 s. Exponential blow-up takes minutes.
        assert!(started.elapsed().as_millis() < 10_000, "a 600-byte template must not take seconds");
    }

    #[test]
    fn keys_that_are_not_strings_keep_their_python_value_and_the_section_position() {
        // `y` and `N` are strings to PyYAML; `123` and `Yes` are an int and a bool, reported at the `Parameters` key.
        let y = "Parameters:\n  y:\n    Type: String\n  N:\n    Type: String\n  123:\n    Type: String\n  Yes:\n    Type: String\n\
Resources:\n  R:\n    Type: X\n    Properties:\n      A: !Ref y\n      B:\n        Ref: N\n";
        assert_eq!(lint(y), ["1:1:1:11:W2001:Parameter 123 not used.", "1:1:1:11:W2001:Parameter True not used."]);
    }

    #[test]
    fn sub_names_follow_the_cfn_lint_regex() {
        let mut v = Vec::new();
        sub_names("a ${ One } ${!Literal} ${Two.Arn} ${Split\nLine} ${} tail ${Open", &mut v);
        assert_eq!(v, ["One", "Two.Arn"]);
    }

    #[test]
    fn yaml_1_1_scalars_are_not_strings_but_tagged_scalars_are() {
        // `Ref: 123` loads as the integer 123, which is not the parameter named "123"; `!Ref 123` loads as the string.
        let head = "Parameters:\n  \"123\":\n    Type: String\nResources:\n  R:\n    Type: X\n    Properties:\n";
        assert_eq!(lint(&format!("{head}      A:\n        Ref: 123\n")), ["2:3:2:8:W2001:Parameter 123 not used."]);
        assert!(lint(&format!("{head}      A: !Ref 123\n")).is_empty());
    }
}
