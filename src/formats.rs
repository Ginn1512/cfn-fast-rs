//! The `format` keyword (cfn-lint 1.61.0 `jsonschema/_format.py` and the child rules of E1103 in `rules/formats/`).
//!
//! A format that cfn-lint's checker knows reports `'x' is not a 'ipv4-network'` under the rule that owns the walk
//! (E3002 for resource properties); an `AWS::...` format reports under its own child rule (E1150...), which matters
//! here only inside composite keywords (`anyOf` gives E3017). A format whose check is not ported answers "unknown":
//! composite keywords give up on it and nothing is printed, rather than a guess.
use crate::pyre::Regex;

/// What a format check says about a string.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Valid,
    /// The message and the child rule that owns it (`None`: the rule walking the value).
    Invalid(String, Option<&'static str>),
    Unknown,
}

const ARN: &str = r"^arn:aws[a-zA-Z-]*:";

/// The child rules of E1103 in cfn-lint's order: id, format, pattern (`FormatKeyword`).
fn child(format: &str) -> Option<(&'static str, String)> {
    let (id, pattern) = match format {
        "AWS::ACM::Certificate.Arn" => ("E1159", format!(r"{ARN}acm:[a-z0-9-]+:\d{{12}}:certificate/.+$")),
        "AWS::IAM::Role.Arn" => ("E1156", format!(r"{ARN}iam::\d{{12}}:role/.+$")),
        "AWS::IAM::Role.Name" => ("E1165", r"^(/[!-~]+/)?[a-zA-Z0-9_+=,.@-]{1,64}$".into()),
        "AWS::EC2::Image.Id" => ("E1152", r"^ami-([0-9a-z]{8}|[0-9a-z]{17})$".into()),
        "AWS::KMS::Alias.AliasName" => ("E1164", r"^alias/[a-zA-Z0-9:/_-]+$".into()),
        "AWS::KMS::Key.Arn" => ("E1157", format!(r"{ARN}kms:[a-z0-9-]+:\d{{12}}:(key|alias)/.+$")),
        "AWS::KMS::Key.Id" => {
            ("E1162", r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32}|alias/[a-zA-Z0-9/_-]+)$".into())
        }
        "AWS::Lambda::Function.Arn" => ("E1160", format!(r"{ARN}lambda:[a-z0-9-]+:\d{{12}}:function:.+(:.+)?$")),
        "AWS::Logs::LogGroup.Name" => ("E1155", r"^[\.\-_\/#A-Za-z0-9]{1,512}\Z".into()),
        "AWS::S3::Bucket.Name" => ("E1161", r"^(?![.\-])(?!.*\.\.)(?!.*\-\.)(?!.*\.\-)[a-z0-9.\-]{3,63}(?<![.\-])$".into()),
        "AWS::EC2::SecurityGroup.Id" => ("E1150", r"^sg-([a-fA-F0-9]{8}|[a-fA-F0-9]{17})$".into()),
        "AWS::EC2::SecurityGroup.Name" => ("E1153", r"^[a-zA-Z0-9 \._\-:\/()#\,@\[\]+=&;\{\}!\$\*]+$".into()),
        "AWS::SNS::Topic.Arn" => ("E1158", format!(r"{ARN}sns:[a-z0-9-]+:\d{{12}}:.+$")),
        "AWS::EC2::Subnet.Id" => ("E1154", r"^subnet-(([0-9A-Fa-f]{8})|([0-9A-Fa-f]{17}))$".into()),
        "AWS::EC2::VPC.Id" => ("E1151", r"^vpc-(([0-9A-Fa-f]{8})|([0-9A-Fa-f]{17}))$".into()),
        _ => return None,
    };
    Some((id, pattern))
}

/// `Format.format` (E1103) on a Python `str`; `cfn_path` is `context.path.cfn_path_string`.
pub fn check(format: &str, s: &str, cfn_path: &str) -> Verdict {
    let builtin = |ok: Option<bool>| match ok {
        Some(true) => Verdict::Valid,
        Some(false) => Verdict::Invalid(format!("{} is not a {}", crate::load::py_repr(s), crate::load::py_repr(format)), None),
        None => Verdict::Unknown,
    };
    match format {
        "email" => return builtin(Some(s.contains('@'))),
        "ipv4" => return builtin(Some(ipv4(s).is_some())),
        "ipv4-network" => return builtin(Some(ipv4_network(s))),
        "date-time" => return builtin(Some(date_time(s))),
        "time" => return builtin(Some(date_time(&format!("1970-01-01T{s}")))),
        "ipv6" => return builtin(Some(!s.contains('/') && matches!(ipv6(s), Some((_, false))))),
        "ipv6-network" => return builtin(Some(ipv6_network(s))),
        // cfn-lint 1.64: `IPv4Network(s, strict=False)`, host bits allowed
        "ipv4-network-non-strict" => return builtin(Some(ipv4_network_parts(s).is_some())),
        "ipv6-network-non-strict" => return builtin(Some(ipv6_network_parts(s).is_some())),
        // `date.fromisoformat` raises on a day out of range (uncaught in cfn-lint): not guessed; `regex` is the `regex`
        // module's compiler, which pyre is not
        "date" => return builtin(date(s)),
        "regex" => return Verdict::Unknown,
        _ => {}
    }
    let Some((id, pattern)) = child(format) else { return Verdict::Valid };
    // ImageId: EC2 resolves `resolve:ssm` at launch; S3BucketName: an empty name lets CloudFormation pick one
    if id == "E1152"
        && s.starts_with("resolve:ssm")
        && ["Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData/ImageId", "Resources/AWS::EC2::Instance/Properties/ImageId"].contains(&cfn_path)
    {
        return Verdict::Valid;
    }
    if id == "E1161" && s.is_empty() && cfn_path == "Resources/AWS::S3::Bucket/Properties/BucketName" {
        return Verdict::Valid;
    }
    // the S3 pattern ends in a lookbehind, which pyre does not read: spelled out (same answers, `$` included)
    let matched = if id == "E1161" { Some(s3_bucket_name(s)) } else { Regex::new(&pattern).ok().map(|re| re.search(s)) };
    match matched {
        None => Verdict::Unknown,
        Some(true) => Verdict::Valid,
        Some(false) => Verdict::Invalid(
            format!("{} is not a {} with pattern {}", crate::load::py_repr(s), crate::load::py_repr(format), crate::load::py_repr(&pattern)),
            Some(id),
        ),
    }
}

/// `^(?![.\-])(?!.*\.\.)(?!.*\-\.)(?!.*\.\-)[a-z0-9.\-]{3,63}(?<![.\-])$` (Python `$` also matches before a last `\n`).
fn s3_bucket_name(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let edge = |c: Option<char>| matches!(c, Some('.' | '-'));
    (3..=63).contains(&body.len())
        && body.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !edge(body.chars().next())
        && !edge(body.chars().last())
        && !["..", "-.", ".-"].iter().any(|p| body.contains(p))
}

fn ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `ipaddress.IPv4Address(s)` (Python 3.13): four decimal octets, no leading zeros.
fn ipv4(s: &str) -> Option<u32> {
    let octets: Vec<&str> = s.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    octets.iter().try_fold(0u32, |acc, o| {
        if !ascii_digits(o) || o.len() > 3 || (o.len() > 1 && o.starts_with('0')) {
            return None;
        }
        let v: u32 = o.parse().ok()?;
        (v <= 255).then_some(acc << 8 | v)
    })
}

/// `IPv6Address._ip_int_from_string` after `_split_scope_id`: the address and whether it carries a scope id.
fn ipv6(s: &str) -> Option<(u128, bool)> {
    let (addr, with_scope) = match s.split_once('%') {
        Some((_, sc)) if sc.is_empty() || sc.contains('%') => return None,
        Some((a, _)) => (a, true),
        None => (s, false),
    };
    if addr.is_empty() || addr.len() > 45 {
        return None;
    }
    let mut parts: Vec<String> = addr.splitn(10, ':').map(str::to_string).collect();
    if parts.len() < 3 {
        return None;
    }
    if parts[parts.len() - 1].contains('.') {
        let v4 = ipv4(&parts.pop()?)?;
        parts.push(format!("{:x}", v4 >> 16));
        parts.push(format!("{:x}", v4 & 0xFFFF));
    }
    if parts.len() > 9 {
        return None;
    }
    let last = parts.len() - 1;
    let mut skip = None;
    #[allow(clippy::needless_range_loop)]
    for i in 1..last {
        if parts[i].is_empty() {
            if skip.is_some() {
                return None;
            }
            skip = Some(i);
        }
    }
    let (hi, lo) = match skip {
        Some(k) => {
            let (mut hi, mut lo) = (k, parts.len() - k - 1);
            if parts[0].is_empty() {
                hi -= 1;
                if hi != 0 {
                    return None;
                }
            }
            if parts[last].is_empty() {
                lo -= 1;
                if lo != 0 {
                    return None;
                }
            }
            if 8 < hi + lo + 1 {
                return None;
            }
            (hi, lo)
        }
        None => {
            if parts.len() != 8 || parts[0].is_empty() || parts[last].is_empty() {
                return None;
            }
            (8, 0)
        }
    };
    let hextet = |h: &str| -> Option<u128> {
        (!h.is_empty() && h.len() <= 4 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u128::from_str_radix(h, 16).ok()).flatten()
    };
    let mut ip: u128 = 0;
    for h in &parts[..hi] {
        ip = ip << 16 | hextet(h)?;
    }
    ip = ip.checked_shl(16 * (8 - (hi + lo)) as u32).unwrap_or(0);
    for h in &parts[parts.len() - lo..] {
        ip = ip << 16 | hextet(h)?;
    }
    Some((ip, with_scope))
}

/// `ipaddress.IPv6Network(s)` (`strict`): `addr[%scope][/prefixlen]`, no host bits set.
fn ipv6_network(s: &str) -> bool {
    let Some((addr, len)) = ipv6_network_parts(s) else { return false };
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    addr & mask == addr
}

/// The address and prefix length of `IPv6Network(s, strict=False)`; `None` where it raises.
fn ipv6_network_parts(s: &str) -> Option<(u128, u32)> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 2 {
        return None;
    }
    let (addr, _) = ipv6(parts[0])?;
    let len = match parts.get(1) {
        None => 128,
        Some(p) if ascii_digits(p) && p.trim_start_matches('0').len() <= 3 => match p.parse::<u32>() {
            Ok(n) if n <= 128 => n,
            _ => return None,
        },
        Some(_) => return None,
    };
    Some((addr, len))
}

/// `_RE_DATE.fullmatch` then `date.fromisoformat`; `None` when Python would raise (year 0, a day out of range).
fn date(s: &str) -> Option<bool> {
    let b = s.as_bytes();
    let d = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let month = (b.get(5) == Some(&b'0') && matches!(b.get(6), Some(b'1'..=b'9'))) || (b.get(5) == Some(&b'1') && matches!(b.get(6), Some(b'0'..=b'2')));
    if !(b.len() == 10 && (0..4).all(d) && b[4] == b'-' && month && b[7] == b'-' && d(8) && d(9)) {
        return Some(false);
    }
    let (y, m, day): (u32, u32, u32) = (s[..4].parse().ok()?, s[5..7].parse().ok()?, s[8..].parse().ok()?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let last = match m {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (y >= 1 && (1..=last).contains(&day)).then_some(true)
}

/// `_prefix_from_ip_int`: the mask is ones then zeros.
fn prefix_of(mask: u32) -> Option<u32> {
    let zeros = mask.trailing_zeros().min(32);
    let len = 32 - zeros;
    let ones = if zeros == 32 { 0 } else { mask >> zeros };
    (u64::from(ones) == (1u64 << len) - 1).then_some(len)
}

/// `ipaddress.IPv4Network(s)` with `strict=True`: `addr[/prefix|/netmask|/hostmask]`, no host bits set.
fn ipv4_network(s: &str) -> bool {
    let Some((addr, len)) = ipv4_network_parts(s) else { return false };
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    addr & mask == addr
}

/// The address and prefix length of `IPv4Network(s, strict=False)`; `None` where it raises.
fn ipv4_network_parts(s: &str) -> Option<(u32, u32)> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 2 {
        return None;
    }
    let addr = ipv4(parts[0])?;
    let len = match parts.get(1) {
        None => 32,
        Some(p) if ascii_digits(p) => match p.trim_start_matches('0').len() <= 2 {
            true => match p.parse::<u32>() {
                Ok(n) if n <= 32 => n,
                _ => return None,
            },
            false => return None,
        },
        Some(p) => ipv4(p).and_then(|m| prefix_of(m).or_else(|| prefix_of(!m)))?,
    };
    Some((addr, len))
}

/// `_RE_DATE_TIME.fullmatch` (ASCII digits; the offset is spelled `[+-][+-]HH:MM` in cfn-lint, kept as is).
fn date_time(s: &str) -> bool {
    let b = s.as_bytes();
    let d = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let hour = |i: usize| (matches!(b.get(i), Some(b'0' | b'1')) && d(i + 1)) || (at(i, b'2') && matches!(b.get(i + 1), Some(b'0'..=b'3')));
    let minute = |i: usize| matches!(b.get(i), Some(b'0'..=b'5')) && d(i + 1);
    let month = (at(5, b'0') && matches!(b.get(6), Some(b'1'..=b'9'))) || (at(5, b'1') && matches!(b.get(6), Some(b'0'..=b'2')));
    if !((0..4).all(d) && at(4, b'-') && month && at(7, b'-') && d(8) && d(9) && at(10, b'T')) {
        return false;
    }
    if !(hour(11) && at(13, b':') && minute(14) && at(16, b':') && minute(17)) {
        return false;
    }
    let mut i = 19;
    if at(i, b'.') && d(i + 1) {
        i += 1;
        while d(i) {
            i += 1;
        }
    }
    if at(i, b'Z') {
        return i + 1 == b.len();
    }
    let sign = |i: usize| matches!(b.get(i), Some(b'+' | b'-'));
    sign(i) && sign(i + 1) && hour(i + 2) && at(i + 4, b':') && minute(i + 5) && i + 7 == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_ipaddress() {
        for ok in ["10.0.0.0/8", "0.0.0.0/0", "1.2.3.4", "1.2.3.4/32", "10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "10.0.0.0/08", "10.0.0.0/0008"] {
            assert!(ipv4_network(ok), "{ok}");
        }
        for bad in ["192.168.1.0/0", "10.0.0.0/33", "x", "ami-123", "2010-09-10", "01.2.3.4/32", "1.2.3/24", "1.2.3.4/", "1.2.3.4/1/2", "256.0.0.0/8", "10.0.0.0/255.0.255.0", " 1.2.3.4"] {
            assert!(!ipv4_network(bad), "{bad}");
        }
    }

    /// `tests/formats/ipv6_date.tsv`: what Python 3.13's `ipaddress` and `datetime` say (1 valid, 0 invalid, E raises).
    #[test]
    fn ipv6_and_date_follow_python() {
        let mut bad = Vec::new();
        for line in include_str!("../tests/formats/ipv6_date.tsv").lines() {
            let mut f = line.splitn(3, '\t');
            let (format, text, want) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
            let crate::schema::Json::Str(s) = crate::schema::parse_json(text).unwrap() else { panic!("{text}") };
            let got = match check(format, &s, "") {
                Verdict::Valid => "1",
                Verdict::Invalid(..) => "0",
                Verdict::Unknown => "E",
            };
            if got != want {
                bad.push(format!("{format} {text}: want {want} got {got}"));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    #[test]
    fn date_times() {
        assert!(date_time("2020-01-01T10:00:00Z") && date_time("2020-12-31T23:59:59.5+-05:00"));
        assert!(!date_time("2020-01-01T10:00:00+05:00") && !date_time("2020-13-01T10:00:00Z") && !date_time("2020-01-01 10:00:00Z"));
    }

    #[test]
    fn child_formats() {
        assert_eq!(check("AWS::KMS::Key.Id", "alias/x", ""), Verdict::Valid);
        assert!(matches!(check("AWS::KMS::Key.Id", "aws/sns", ""), Verdict::Invalid(_, Some("E1162"))));
        assert_eq!(check("ipv4-network", "x", ""), Verdict::Invalid("'x' is not a 'ipv4-network'".into(), None));
        assert_eq!(check("json", "x", ""), Verdict::Valid);
    }

    #[test]
    fn patterns_compile() {
        for f in ["AWS::ACM::Certificate.Arn", "AWS::IAM::Role.Arn", "AWS::IAM::Role.Name", "AWS::EC2::Image.Id", "AWS::KMS::Alias.AliasName", "AWS::KMS::Key.Arn", "AWS::KMS::Key.Id", "AWS::Lambda::Function.Arn", "AWS::Logs::LogGroup.Name", "AWS::S3::Bucket.Name", "AWS::EC2::SecurityGroup.Id", "AWS::EC2::SecurityGroup.Name", "AWS::SNS::Topic.Arn", "AWS::EC2::Subnet.Id", "AWS::EC2::VPC.Id"] {
            let (id, p) = child(f).unwrap();
            assert!(id == "E1161" || Regex::new(&p).is_ok(), "{f}");
        }
        assert!(s3_bucket_name("my-bucket.1") && s3_bucket_name("abc\n"));
        assert!(!s3_bucket_name("ab") && !s3_bucket_name("-abc") && !s3_bucket_name("abc.") && !s3_bucket_name("a..b") && !s3_bucket_name("Abc"));
        assert_eq!(check("AWS::S3::Bucket.Name", "", "Resources/AWS::S3::Bucket/Properties/BucketName"), Verdict::Valid);
    }
}
