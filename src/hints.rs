//! `--hints`: cfnrs's own fix suggestions, off by default so that the output stays cfn-lint's byte for byte.
//! cfn-lint already says "Did you mean 'BucketName'?" for a misspelt property (E3002). With `--hints` cfnrs says the
//! same where cfn-lint only lists what is allowed: a misspelt resource type (E3006), a `Ref` or `GetAtt` to a name
//! that is not there (E1010, E1020, E6101...) and any other "'X' is not one of [...]" (allowed values). The hint is
//! appended to the message, so every format (pretty, parseable, json, sarif, junit) carries it.
use crate::load::{Kind, Node};
use crate::rules::Finding;
use crate::schema::ratio;
use std::sync::atomic::{AtomicBool, Ordering};

static ON: AtomicBool = AtomicBool::new(false);

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Take `--hints` out of the arguments (not past `--`) and switch the suggestions on.
pub fn take_flag(argv: &mut Vec<String>) {
    if strip(argv) {
        ON.store(true, Ordering::Relaxed);
    }
}

/// Remove every `--hints` before `--`; whether there was one.
fn strip(argv: &mut Vec<String>) -> bool {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let mut i = 0;
    let mut seen = false;
    argv.retain(|a| {
        let drop = i < end && a == "--hints";
        i += 1;
        seen |= drop;
        !drop
    });
    seen
}

/// Append a suggestion to each finding that has one. `template` is the file as loaded, for the words YAML turned
/// into booleans.
pub fn apply(out: &mut [Finding], template: &Node) {
    for f in out.iter_mut() {
        if let Some(n) = note(f.rule, &f.message, |truth| plain_bool_on_line(template, f.start.line, truth)) {
            f.message.push_str(&format!(" ({n})"));
        }
    }
}

/// The text in brackets added to one message, if any.
pub fn note(rule: &str, message: &str, written: impl FnOnce(bool) -> Option<String>) -> Option<String> {
    // `Status: On`: YAML 1.1 reads an unquoted On, Off, Yes, No, True or False as a boolean, so cfn-lint says
    // "True is not one of [...]" about a value the author never wrote as True
    if let Some((truth, list)) = bool_not_one_of(message) {
        let names = parse_list(list)?;
        // `!GetAtt [Yes, Arn]`, `Ref: On`: the list is names, so the word was meant as a name, not as one of them
        if matches!(rule, "E1010" | "E1019" | "E1020" | "E6101") {
            return Some(match written(truth) {
                Some(w) if is_literal_bool(&w) => return None,
                Some(w) => format!("YAML reads the unquoted {w} as {truth}; write '{w}' in quotes if it is a name"),
                None => format!("YAML reads an unquoted {} as {truth}; put the name in quotes", if truth { "On or Yes" } else { "Off or No" }),
            });
        }
        let fix = match meant(truth, &names) {
            Some(m) => format!("did you mean {}?", quote(m)),
            None => "none of these words is a boolean".into(),
        };
        return Some(match written(truth) {
            // `true`/`false` as written (JSON, or YAML on purpose): no trap to explain
            Some(w) if is_literal_bool(&w) => fix,
            Some(w) => format!("YAML reads the unquoted {w} as {truth}; {fix}"),
            None => format!("if you wrote an unquoted {} in YAML, it was read as {truth}; {fix}", if truth { "On or Yes" } else { "Off or No" }),
        });
    }
    // `FifoQueue: "yes"`: a boolean property given, in quotes, a word that YAML reads as a boolean unquoted
    if let Some(word) = message.strip_suffix("' is not of type 'boolean'").and_then(|m| m.strip_prefix('\'')) {
        return match word.to_ascii_lowercase().as_str() {
            "yes" | "on" => Some("did you mean true?".into()),
            "no" | "off" => Some("did you mean false?".into()),
            _ => None,
        };
    }
    if let Some(h) = hint(rule, message) {
        return Some(format!("did you mean {}?", quote(&h)));
    }
    // a Ref or GetAtt to a name with nothing close: say plainly that it is not there instead of saying nothing
    let (value, rest) = not_one_of(message)?;
    // only the plain "'X' is not one of [...]": "... in ['us-east-1']" names an attribute, and "... when
    // {'Ref': 'AWS::Region'} is resolved" a value the author did not write
    if !rest.ends_with(']') || rest.contains("] ") || parse_list(rest)?.contains(&value) {
        return None;
    }
    match rule {
        "E1020" | "E6101" => Some(format!("no parameter or resource named {} in this template", quote(value))),
        "E1010" => Some(format!("no resource named {} in this template", quote(value))),
        _ => None,
    }
}

/// `True is not one of [...]` (or False) at the start of the message: the boolean and the text from `[`.
fn bool_not_one_of(message: &str) -> Option<(bool, &str)> {
    if let Some(r) = message.strip_prefix("True is not one of [") {
        return Some((true, r));
    }
    message.strip_prefix("False is not one of [").map(|r| (false, r))
}

/// The allowed value that means on (or off), when the list has one.
fn meant<'a>(truth: bool, names: &[&'a str]) -> Option<&'a str> {
    let wanted: &[&str] = if truth {
        &["enabled", "enable", "active", "on", "yes", "true"]
    } else {
        &["disabled", "disable", "suspended", "inactive", "off", "no", "false", "none"]
    };
    wanted.iter().find_map(|w| names.iter().copied().find(|n| n.eq_ignore_ascii_case(w)))
}

/// `true` or `false` as PyYAML resolves them: written that way on purpose, not the On/Off/Yes/No trap.
fn is_literal_bool(w: &str) -> bool {
    matches!(w, "true" | "True" | "TRUE" | "false" | "False" | "FALSE")
}

/// The YAML 1.1 boolean a plain scalar resolves to, in PyYAML's spellings (lower, Title or UPPER case only).
fn yaml_bool(w: &str) -> Option<bool> {
    let spelt = |word: &str| [word.to_string(), word[..1].to_uppercase() + &word[1..], word.to_uppercase()].contains(&w.to_string());
    if ["yes", "on", "true"].iter().any(|x| spelt(x)) {
        Some(true)
    } else if ["no", "off", "false"].iter().any(|x| spelt(x)) {
        Some(false)
    } else {
        None
    }
}

/// The one unquoted scalar on `line` that YAML 1.1 reads as the boolean `truth`, as written (`On`, `yes`...).
fn plain_bool_on_line(t: &Node, line: usize, truth: bool) -> Option<String> {
    fn walk<'a>(n: &'a Node, line: usize, truth: bool, found: &mut Vec<&'a str>) {
        match &n.kind {
            Kind::Scalar { value, plain } => {
                if *plain && n.start.line == line && yaml_bool(value) == Some(truth) {
                    found.push(value);
                }
            }
            Kind::Seq(items) => items.iter().for_each(|i| walk(i, line, truth, found)),
            Kind::Map(pairs) => pairs.iter().for_each(|(_, v)| walk(v, line, truth, found)),
        }
    }
    let mut found = Vec::new();
    walk(t, line, truth, &mut found);
    // a minified JSON file has every value on line 1: when all of them are written true/false, so was this one
    if !found.is_empty() && found.iter().all(|w| is_literal_bool(w)) {
        return Some(found[0].to_string());
    }
    match found[..] {
        [one] => Some(one.to_string()),
        _ => None,
    }
}

/// The suggestion for one message, if any.
pub fn hint(rule: &str, message: &str) -> Option<String> {
    if rule == "E3006" {
        let rest = message.strip_prefix("Resource type '")?;
        let (ty, rest) = rest.split_once("' does not exist in '")?;
        let region = rest.strip_suffix('\'')?;
        // a real type that this region does not offer: the nearest name would be another resource
        if crate::providers::exists_in_any_region(ty) {
            return None;
        }
        let types = crate::providers::all_types(region);
        // candidates as E3006 sees them: `--override-spec` can take a type out of the region
        let near = types.iter().map(String::as_str).filter(|c| *c != ty && crate::providers::has_type_now(region, c));
        return closest(ty, near, 0.8);
    }
    // an instance class or node type not offered in the region is rarely a typo: the nearest name is another size
    if matches!(rule, "E3025" | "E3647") {
        return None;
    }
    let (value, list) = not_one_of(message)?;
    let names = parse_list(list)?;
    if names.contains(&value) {
        return None;
    }
    closest(value, names.into_iter(), 0.8)
}

/// `'X' is not one of [...]` at the start of the message: X and the text from `[`.
fn not_one_of(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix('\'')?;
    let (value, rest) = rest.split_once("' is not one of [")?;
    if value.contains(['\'', '\\']) {
        return None;
    }
    Some((value, rest))
}

/// The strings of a Python list repr up to its `]`; `None` when an item is not a plain quoted string.
fn parse_list(mut s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    loop {
        if let Some(r) = s.strip_prefix(']') {
            let _ = r;
            return Some(out);
        }
        let r = s.strip_prefix('\'')?;
        let end = r.find('\'')?;
        let item = &r[..end];
        if item.contains('\\') {
            return None;
        }
        out.push(item);
        s = &r[end + 1..];
        s = s.strip_prefix(", ").unwrap_or(s);
    }
}

/// The candidate most like `value` (case is ignored when comparing), when it is alike enough. 0.8 is the cut-off
/// cfn-lint uses for its own "Did you mean" (E3002); 0.6 (difflib's default) suggested unrelated names on the corpus
/// ('headbucket' for 'createbucket', a missing role for a function).
fn closest<'a>(value: &str, candidates: impl Iterator<Item = &'a str>, cutoff: f64) -> Option<String> {
    let v = value.to_lowercase();
    let mut best: Option<(f64, &str)> = None;
    for c in candidates {
        let r = ratio(&v, &c.to_lowercase());
        if r >= cutoff && best.is_none_or(|(b, _)| r > b) {
            best = Some((r, c));
        }
    }
    best.map(|(_, c)| c.to_string())
}

fn quote(s: &str) -> String {
    format!("'{s}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_names_values_and_types() {
        let refs = "'Buckt' is not one of ['Env', 'Bucket', 'Queue', 'AWS::Region']";
        assert_eq!(hint("E6101", refs).as_deref(), Some("Bucket"));
        assert_eq!(hint("E1010", "'Arnn' is not one of ['Arn', 'DomainName', 'WebsiteURL'] in ['us-east-1']").as_deref(), Some("Arn"));
        assert_eq!(hint("E3030", "'enabled' is not one of ['Enabled', 'Suspended']").as_deref(), Some("Enabled"));
        assert_eq!(hint("E3006", "Resource type 'AWS::SQS::Queu' does not exist in 'us-east-1'").as_deref(), Some("AWS::SQS::Queue"));
        assert_eq!(hint("E3006", "Resource type 'AWS::Ec2::instance' does not exist in 'us-east-1'").as_deref(), Some("AWS::EC2::Instance"));
    }

    #[test]
    fn says_nothing_without_a_close_match() {
        assert_eq!(hint("E1020", "'Zzzz' is not one of ['Env', 'Bucket']"), None);
        assert_eq!(hint("E3006", "Resource type 'Custom::Thing' does not exist in 'us-east-1'"), None);
        // spelt right, only missing from the region
        assert_eq!(hint("E3006", "Resource type 'AWS::Bedrock::Agent' does not exist in 'ap-southeast-4'"), None);
        assert_eq!(hint("E3012", "1 is not of type 'string'"), None);
        assert_eq!(hint("E1020", "'a\\'b' is not one of ['ab']"), None);
        assert_eq!(hint("E3025", "'db.x1e.xlarge' is not one of ['db.m3.xlarge', 'db.r4.xlarge'] in 'us-east-1'"), None);
    }

    #[test]
    fn notes_for_yaml_booleans_and_missing_names() {
        let none = |_| None;
        let on = |_| Some("On".to_string());
        let lit = |_| Some("true".to_string());
        assert_eq!(note("E3030", "True is not one of ['Enabled', 'Suspended']", on).as_deref(), Some("YAML reads the unquoted On as true; did you mean 'Enabled'?"));
        // the word is not known (two on one line, or stdin): name the usual ones
        assert_eq!(note("E3030", "False is not one of ['Enabled', 'Suspended']", none).as_deref(), Some("if you wrote an unquoted Off or No in YAML, it was read as false; did you mean 'Suspended'?"));
        // `true` written on purpose (JSON): only the value
        assert_eq!(note("E3030", "True is not one of ['Enabled', 'Suspended']", lit).as_deref(), Some("did you mean 'Enabled'?"));
        assert_eq!(note("E3030", "False is not one of ['Active', 'PassThrough']", none).as_deref(), Some("if you wrote an unquoted Off or No in YAML, it was read as false; none of these words is a boolean"));
        // the name is in the list after all: nothing to say
        assert_eq!(note("E1020", "'Env' is not one of ['Env', 'Bucket']", none), None);
        assert_eq!(note("E3012", "'Off' is not of type 'boolean'", none).as_deref(), Some("did you mean false?"));
        assert_eq!(note("E3012", "'maybe' is not of type 'boolean'", none), None);
        assert_eq!(note("E1020", "'Zzzz' is not one of ['Env', 'Bucket']", none).as_deref(), Some("no parameter or resource named 'Zzzz' in this template"));
        assert_eq!(note("E1010", "'Role' is not one of ['Bucket', 'Fn']", none).as_deref(), Some("no resource named 'Role' in this template"));
        // the attribute form of E1010: a wrong attribute, not a missing resource
        assert_eq!(note("E1010", "'Zzz' is not one of ['Arn', 'DomainName'] in ['us-east-1']", none), None);
        assert_eq!(note("E1010", "'Arnn' is not one of ['Arn', 'DomainName'] in ['us-east-1']", none).as_deref(), Some("did you mean 'Arn'?"));
        // a value resolved from a pseudo parameter: the author never wrote 'us-east-1', so no "no resource named" note
        assert_eq!(note("E1010", "'us-east-1' is not one of ['Bucket'] when {'Ref': 'AWS::Region'} is resolved", none), None);
        assert_eq!(note("E6101", "'Zzzz' is not one of ['Env', 'Bucket']", none).as_deref(), Some("no parameter or resource named 'Zzzz' in this template"));
        // `!GetAtt [Yes, Arn]`: a name read as a boolean is not a value to pick from the list
        let yes = |_| Some("Yes".to_string());
        assert_eq!(note("E1010", "True is not one of ['Enabled', 'Fn']", yes).as_deref(), Some("YAML reads the unquoted Yes as true; write 'Yes' in quotes if it is a name"));
        assert_eq!(note("E1020", "True is not one of ['Enabled', 'Fn']", lit), None);
        // PyYAML does not read y or n as a boolean
        assert_eq!(note("E3012", "'y' is not of type 'boolean'", none), None);
    }

    #[test]
    fn the_word_yaml_turned_into_a_boolean() {
        let t = crate::load::load("A:\n  B: On\n  C: [yes, 'no']\n  D: {E: Off, F: no}\n  G: {H: On, I: yEs, J: Off}\n").unwrap().unwrap();
        assert_eq!(plain_bool_on_line(&t, 2, true).as_deref(), Some("On"));
        // the word must mean what the message says
        assert_eq!(plain_bool_on_line(&t, 2, false), None);
        assert_eq!(plain_bool_on_line(&t, 3, true).as_deref(), Some("yes"));
        // two on one line: cannot tell which
        assert_eq!(plain_bool_on_line(&t, 4, false), None);
        // yEs is a string to PyYAML; Off is false
        assert_eq!(plain_bool_on_line(&t, 5, true).as_deref(), Some("On"));
        assert_eq!(yaml_bool("ON"), Some(true));
        assert_eq!(yaml_bool("oN"), None);
        // minified JSON: every value on line 1, all written true, so this one was too
        let json = crate::load::load("{\"A\": {\"S\": true, \"O\": true}}").unwrap().unwrap();
        assert_eq!(plain_bool_on_line(&json, 1, true).as_deref(), Some("true"));
    }

    #[test]
    fn flag_is_taken_only_before_double_dash() {
        let mut a: Vec<String> = ["x", "--hints", "--", "--hints"].iter().map(|s| s.to_string()).collect();
        // strip, not take_flag: the switch is process-wide and the other tests expect it off
        assert!(strip(&mut a));
        assert_eq!(a, ["x", "--", "--hints"]);
    }
}
