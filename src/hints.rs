//! `--hints`: cfnrs's own fix suggestions, off by default so that the output stays cfn-lint's byte for byte.
//! cfn-lint already says "Did you mean 'BucketName'?" for a misspelt property (E3002). With `--hints` cfnrs says the
//! same where cfn-lint only lists what is allowed: a misspelt resource type (E3006), a `Ref` or `GetAtt` to a name
//! that is not there (E1010, E1020, E6101...) and any other "'X' is not one of [...]" (allowed values). The hint is
//! appended to the message, so every format (pretty, parseable, json, sarif, junit) carries it.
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

/// Append a suggestion to each finding that has one.
pub fn apply(out: &mut [Finding]) {
    for f in out.iter_mut() {
        if let Some(h) = hint(f.rule, &f.message) {
            f.message.push_str(&format!(" (did you mean {}?)", quote(&h)));
        }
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
    fn flag_is_taken_only_before_double_dash() {
        let mut a: Vec<String> = ["x", "--hints", "--", "--hints"].iter().map(|s| s.to_string()).collect();
        // strip, not take_flag: the switch is process-wide and the other tests expect it off
        assert!(strip(&mut a));
        assert_eq!(a, ["x", "--", "--hints"]);
    }
}
