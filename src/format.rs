//! Output formats of cfn-lint: default, quiet, parseable, pretty, json, junit and sarif, byte for byte.
use std::collections::BTreeSet;
use std::io::IsTerminal;

/// The rule table (data/rules.tsv): id (a trailing `*` marks an experimental rule), short description, description,
/// url (with the common prefixes abbreviated to one control byte).
const TABLE: &str = include_str!("../data/rules.tsv");

#[derive(Clone, Copy)]
pub struct RuleInfo {
    pub id: &'static str,
    pub short: &'static str,
    pub description: &'static str,
    pub experimental: bool,
    url: &'static str,
}

pub fn rules() -> impl Iterator<Item = RuleInfo> {
    // read once: every template asks for the whole table (enabled rules, experimental ones)
    static ALL: std::sync::OnceLock<Vec<RuleInfo>> = std::sync::OnceLock::new();
    ALL.get_or_init(|| {
        TABLE
            .lines()
            .filter_map(|l| {
                let mut f = l.split('\t');
                let id = f.next()?;
                let short = f.next()?;
                let description = f.next()?;
                Some(RuleInfo { id: id.trim_end_matches('*'), short, description, experimental: id.ends_with('*'), url: f.next().unwrap_or("") })
            })
            // cfnrs's own checks join the table only when they run (`--extra-rules`)
            .chain(crate::rules_extra::RULES.iter().filter(|_| crate::rules_extra::on()).map(|(id, short, description, url)| RuleInfo { id, short, description, experimental: false, url }))
            .collect()
    })
    .iter()
    .copied()
}

impl RuleInfo {
    /// The rule's source url, with the abbreviation byte of the table expanded.
    pub fn source(&self) -> String {
        let long = ["https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/", "https://github.com/aws-cloudformation/cfn-lint/blob/main/docs/cfn-schema-specification.md#", "https://docs.aws.amazon.com/", "https://github.com/aws-cloudformation/cfn-lint"];
        match self.url.as_bytes().first() {
            Some(&b) if (1..=4).contains(&b) => format!("{}{}", long[b as usize - 1], &self.url[1..]),
            _ => self.url.to_string(),
        }
    }
}

pub fn short(id: &str) -> &'static str {
    // asked once per finding: the table is read once, not once per question
    static SHORT: std::sync::OnceLock<std::collections::HashMap<&'static str, &'static str>> = std::sync::OnceLock::new();
    SHORT.get_or_init(|| rules().map(|r| (r.id, r.short)).collect()).get(id).copied().unwrap_or("")
}

/// "error", "warning" or "informational", from the rule id's first letter.
pub fn severity(id: &str) -> &'static str {
    match id.as_bytes().first() {
        Some(b'W') => "warning",
        Some(b'I') => "informational",
        _ => "error",
    }
}

/// One finding, with the file name as cfn-lint holds it (`None` for stdin and for configuration errors).
#[derive(Clone)]
pub struct Match {
    pub file: Option<String>,
    pub rule: String,
    pub message: String,
    pub start: (usize, usize),
    pub end: (usize, usize),
    pub path: Option<Vec<crate::rules::PathSeg>>,
    pub parent: Option<(String, usize)>,
}

impl Match {
    fn file(&self) -> &str {
        self.file.as_deref().unwrap_or("None")
    }
}

fn colored(s: &str, code: &str) -> String {
    if std::io::stdout().is_terminal() { format!("{code}{s}\x1b[0m") } else { s.to_string() }
}

/// Python's `re.sub(r"(\r*\n)+", " ", s)`.
fn one_line(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i, mut from) = (String::with_capacity(s.len()), 0, 0);
    while i < b.len() {
        let mut j = i;
        loop {
            let mut k = j;
            while k < b.len() && b[k] == b'\r' {
                k += 1;
            }
            if k < b.len() && b[k] == b'\n' { j = k + 1 } else { break }
        }
        if j > i {
            out.push_str(&s[from..i]);
            out.push(' ');
            (i, from) = (j, j);
        } else {
            i += 1;
        }
    }
    out.push_str(&s[from..]);
    out
}

/// What `print_matches` returns: `None` when there is nothing to print. `templates` and `rules_used` feed the summary
/// line of `pretty`.
pub fn render(format: &str, m: &[Match], templates: usize, used: &BTreeSet<&'static str>) -> Option<String> {
    let join = |f: &dyn Fn(&Match) -> String| Some(m.iter().map(f).collect::<Vec<_>>().join("\n"));
    match format {
        "pretty" => Some(pretty(m, templates, used.len())),
        "json" => Some(json(m)),
        "junit" => Some(junit(m, used)),
        "sarif" => Some(sarif(m)),
        _ if m.is_empty() => None,
        "quiet" => join(&|x| format!("{}: {} {}:{}", x.rule, short(&x.rule), x.file(), x.start.0)),
        "parseable" => join(&|x| format!("{}:{}:{}:{}:{}:{}:{}", x.file(), x.start.0, x.start.1, x.end.0, x.end.1, x.rule, one_line(&x.message))),
        _ => join(&|x| format!("{} {}\n{}:{}:{}\n", x.rule, x.message, x.file(), x.start.0, x.start.1)),
    }
}

fn pretty(m: &[Match], templates: usize, rules_used: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < m.len() {
        let mut j = i;
        while j < m.len() && m[j].file == m[i].file {
            j += 1;
        }
        out.push(colored(m[i].file(), "\x1b[4m"));
        for level in ["error", "warning", "informational"] {
            for x in m[i..j].iter().filter(|x| severity(&x.rule) == level) {
                let hue = match level {
                    "error" => "\x1b[31m",
                    "warning" => "\x1b[33m",
                    _ => "\x1b[34m",
                };
                out.push(format!("{}{}{}", colored(&format!("{:<20}", format!("{}:{}:", x.start.0, x.start.1)), "\x1b[0m"), colored(&format!("{:<10}", x.rule), hue), x.message));
            }
        }
        out.push(String::new());
        i = j;
    }
    let count = |level: &str| m.iter().filter(|x| severity(&x.rule) == level).count();
    out.push(format!(
        "Cfn-lint scanned {} templates against {} rules and found {} errors, {} warnings, and {} informational violations",
        colored(&templates.to_string(), "\x1b[1:0m"),
        colored(&rules_used.to_string(), "\x1b[1:0m"),
        colored(&count("error").to_string(), "\x1b[31m"),
        colored(&count("warning").to_string(), "\x1b[33m"),
        colored(&count("informational").to_string(), "\x1b[34m"),
    ));
    out.join("\n")
}

/// Exit code of cfn-lint: bit 2 for errors, 4 for warnings, 8 for informational findings at or above `level`.
pub fn exit_code(m: &[Match], level: &str) -> i32 {
    let reach: &[&str] = match level {
        "informational" => &["informational", "warning", "error"],
        "warning" => &["warning", "error"],
        "error" => &["error"],
        _ => &[],
    };
    let mut code = 0;
    for x in m {
        let s = severity(&x.rule);
        if reach.contains(&s) {
            code |= match s {
                "informational" => 8,
                "warning" => 4,
                _ => 2,
            };
        }
    }
    code
}

/// Python's `json.dumps` string: ASCII only, `\uXXXX` (surrogate pairs above the BMP) for the rest.
pub(crate) fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e && (c as u32) != 0x7f => {
                let mut u = [0u16; 2];
                for unit in c.encode_utf16(&mut u) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// One step of a path at `depth` (a list or mapping used as a key is indented like Python does).
fn step(s: &crate::rules::PathSeg, depth: usize, o: &mut String) {
    use crate::rules::PathSeg::{Arr, Key, Num, Obj};
    let pad = |d: usize| " ".repeat(4 * d);
    match s {
        Key(k) => quote(k, o),
        Num(n) => o.push_str(n),
        Arr(l) if l.is_empty() => o.push_str("[]"),
        Arr(l) => {
            o.push_str("[\n");
            for (i, x) in l.iter().enumerate() {
                o.push_str(&pad(depth + 1));
                step(x, depth + 1, o);
                o.push_str(if i + 1 == l.len() { "\n" } else { ",\n" });
            }
            o.push_str(&format!("{}]", pad(depth)));
        }
        Obj(d) if d.is_empty() => o.push_str("{}"),
        Obj(d) => {
            let mut d: Vec<&(String, crate::rules::PathSeg)> = d.iter().collect();
            d.sort_by(|a, b| a.0.cmp(&b.0));
            o.push_str("{\n");
            for (i, (k, x)) in d.iter().enumerate() {
                o.push_str(&pad(depth + 1));
                quote(k, o);
                o.push_str(": ");
                step(x, depth + 1, o);
                o.push_str(if i + 1 == d.len() { "\n" } else { ",\n" });
            }
            o.push_str(&format!("{}}}", pad(depth)));
        }
    }
}

/// MD5 (RFC 1321): cfn-lint's `Match.id` is a UUID built from the digest of the match's text.
fn md5(data: &[u8]) -> [u8; 16] {
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    const R: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend((data.len() as u64 * 8).to_le_bytes());
    for chunk in m.chunks(64) {
        let w: Vec<u32> = chunk.chunks(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let t = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(w[g]).rotate_left(R[i / 16 * 4 + i % 4]));
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// `str(uuid.UUID(hex=md5(text)))`.
fn uuid(text: &str) -> String {
    let d = md5(text.as_bytes());
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// `Path(filename).as_posix() + ":"` of `Match.__repr__`, empty when there is no file name.
fn file_prefix(file: &Option<String>) -> String {
    let Some(f) = file.as_deref().filter(|f| !f.is_empty()) else { return String::new() };
    let parts: Vec<&str> = f.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let body = if parts.is_empty() { ".".to_string() } else { parts.join("/") };
    format!("{}{body}:", if f.starts_with('/') { "/" } else { "" })
}

/// `JsonFormatter.print_matches`: `json.dumps(list(matches), indent=4, sort_keys=True)`.
fn json(m: &[Match]) -> String {
    fn field(o: &mut String, depth: usize, key: &str, last: bool, body: &dyn Fn(&mut String)) {
        o.push_str(&" ".repeat(4 * depth));
        quote(key, o);
        o.push_str(": ");
        body(o);
        o.push_str(if last { "\n" } else { ",\n" });
    }
    if m.is_empty() {
        return "[]".into();
    }
    let info = |id: &str| rules().find(|r| r.id == id);
    let mut o = String::from("[\n");
    for (n, x) in m.iter().enumerate() {
        let prefix = file_prefix(&x.file);
        let short = info(&x.rule).map_or("", |r| r.short);
        let id = uuid(&format!("[{}: {short}] ({}) matched {prefix}{}", x.rule, x.message, x.start.0));
        let pad = |n: usize| " ".repeat(4 * n);
        o.push_str(&pad(1));
        o.push_str("{\n");
        let (desc, url) = info(&x.rule).map_or((String::new(), String::new()), |r| (r.description.to_string(), r.source()));
        field(&mut o, 2, "Filename", false, &|o| match &x.file {
            Some(f) => quote(f, o),
            None => o.push_str("null"),
        });
        field(&mut o, 2, "Id", false, &|o| quote(&id, o));
        field(&mut o, 2, "Level", false, &|o| quote(["Error", "Warning", "Informational"][["error", "warning", "informational"].iter().position(|l| *l == severity(&x.rule)).unwrap_or(0)], o));
        field(&mut o, 2, "Location", false, &|o| {
            o.push_str("{\n");
            let pos = |o: &mut String, key: &str, p: (usize, usize), last: bool| {
                o.push_str(&format!("{}\"{key}\": {{\n{}\"ColumnNumber\": {},\n{}\"LineNumber\": {}\n{}}}{}", pad(3), pad(4), p.1, pad(4), p.0, pad(3), if last { "\n" } else { ",\n" }));
            };
            pos(o, "End", x.end, false);
            o.push_str(&format!("{}\"Path\": ", pad(3)));
            match &x.path {
                None => o.push_str("null"),
                Some(p) if p.is_empty() => o.push_str("[]"),
                Some(p) => {
                    o.push_str("[\n");
                    for (i, s) in p.iter().enumerate() {
                        o.push_str(&pad(4));
                        step(s, 4, o);
                        o.push_str(if i + 1 == p.len() { "\n" } else { ",\n" });
                    }
                    o.push_str(&format!("{}]", pad(3)));
                }
            }
            o.push_str(",\n");
            pos(o, "Start", x.start, true);
            o.push_str(&format!("{}}}", pad(2)));
        });
        field(&mut o, 2, "Message", false, &|o| quote(&x.message, o));
        field(&mut o, 2, "ParentId", false, &|o| match &x.parent {
            Some((head, line)) => quote(&uuid(&format!("{head} matched {prefix}{line}")), o),
            None => o.push_str("null"),
        });
        field(&mut o, 2, "Rule", true, &|o| {
            o.push_str("{\n");
            for (i, (k, v)) in [("Description", desc.as_str()), ("Id", x.rule.as_str()), ("ShortDescription", short), ("Source", url.as_str())].into_iter().enumerate() {
                o.push_str(&format!("{}\"{k}\": ", pad(3)));
                quote(v, o);
                o.push_str(if i == 3 { "\n" } else { ",\n" });
            }
            o.push_str(&format!("{}}}", pad(2)));
        });
        o.push_str(&pad(1));
        o.push_str(if n + 1 == m.len() { "}\n" } else { "},\n" });
    }
    o.push(']');
    o
}

/// `junit_xml`'s attribute text: ET escaping, control characters dropped (`_clean_illegal_xml_chars`), minidom's escapes.
fn xml_attr(s: &str, o: &mut String) {
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\r' => o.push_str("&#13;"),
            '\n' => o.push_str("&#10;"),
            '\t' => o.push_str("&#9;"),
            '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f' => {}
            c => o.push(c),
        }
    }
}

/// The order cfn-lint loads its rules in (`Rules.values()`), which the junit report follows.
const ORDER: &str = include_str!("../data/junit-order.txt");

/// `JUnitFormatter.print_matches`: one test case per rule, failures for the rules that ran, `skipped` for the rest.
fn junit(m: &[Match], used: &BTreeSet<&'static str>) -> String {
    let all: Vec<RuleInfo> = rules().collect();
    let (mut body, mut failures, mut skipped, mut tests) = (String::new(), 0, 0, 0);
    for id in ORDER.split_whitespace() {
        let Some(r) = all.iter().find(|r| r.id == id) else { continue };
        tests += 1;
        body.push_str("\t\t<testcase name=\"");
        xml_attr(&format!("{} {}", r.id, r.short), &mut body);
        body.push('"');
        if !used.contains(r.id) {
            skipped += 1;
            body.push_str(&format!(">\n\t\t\t<skipped type=\"skipped\" message=\"{}\"/>\n\t\t</testcase>\n", if r.experimental { "Experimental rule - not enabled" } else { "Ignored rule" }));
            continue;
        }
        let url = r.source();
        if !url.is_empty() {
            body.push_str(" url=\"");
            xml_attr(&url, &mut body);
            body.push('"');
        }
        let mine: Vec<&Match> = m.iter().filter(|x| x.rule == r.id).collect();
        if mine.is_empty() {
            body.push_str("/>\n");
            continue;
        }
        failures += 1;
        body.push_str(">\n");
        for x in mine {
            body.push_str("\t\t\t<failure type=\"");
            xml_attr(if x.message.is_empty() { "failure" } else { &x.message }, &mut body);
            body.push_str("\" message=\"");
            xml_attr(&format!("{} at {}:{}:{}", x.message, x.file(), x.start.0, x.start.1), &mut body);
            body.push_str("\"/>\n");
        }
        body.push_str("\t\t</testcase>\n");
    }
    format!(
        "<?xml version=\"1.0\" ?>\n<testsuites disabled=\"0\" errors=\"0\" failures=\"{failures}\" tests=\"{tests}\" time=\"0.0\">\n\t<testsuite disabled=\"0\" errors=\"0\" failures=\"{failures}\" name=\"CloudFormation Lint\" skipped=\"{skipped}\" tests=\"{tests}\" time=\"0\">\n{body}\t</testsuite>\n</testsuites>\n"
    )
}

/// `SARIFFormatter.print_matches` through `jschema_to_python.to_json` (indent 2, defaults dropped, renamed keys last).
/// The original lists the rules in the order of a Python `set` of strings, which changes with every run; here they
/// follow the first finding of each rule.
fn sarif(m: &[Match]) -> String {
    let q = |s: &str| {
        let mut o = String::new();
        quote(s, &mut o);
        o
    };
    let mut seen: Vec<&str> = Vec::new();
    for x in m {
        if !seen.contains(&x.rule.as_str()) {
            seen.push(&x.rule);
        }
    }
    let list = |items: Vec<String>, pad: usize| {
        if items.is_empty() {
            return "[]".to_string();
        }
        let p = " ".repeat(pad);
        format!("[\n{}\n{p}]", items.iter().map(|i| format!("{p}  {i}")).collect::<Vec<_>>().join(",\n"))
    };
    let rules_json = list(
        seen.iter()
            .map(|id| {
                let r = rules().find(|r| r.id == *id);
                let (short, desc, url) = r.as_ref().map_or((String::new(), String::new(), String::new()), |r| (r.short.to_string(), r.description.to_string(), r.source()));
                format!("{{\n              \"id\": {},\n              \"fullDescription\": {{\n                \"text\": {}\n              }},\n              \"helpUri\": {},\n              \"shortDescription\": {{\n                \"text\": {}\n              }}\n            }}", q(id), q(&desc), q(&url), q(&short))
            })
            .collect(),
        10,
    );
    let results = list(
        m.iter()
            .map(|x| {
                let level = match severity(&x.rule) {
                    "error" => "\n          \"level\": \"error\",",
                    "informational" => "\n          \"level\": \"note\",",
                    _ => "",
                };
                let uri = x.file.as_deref().map_or(String::new(), |f| format!("\n                  \"uri\": {},", q(f)));
                format!(
                    "{{\n          \"message\": {{\n            \"text\": {}\n          }},{level}\n          \"locations\": [\n            {{\n              \"physicalLocation\": {{\n                \"region\": {{\n                  \"endColumn\": {},\n                  \"endLine\": {},\n                  \"startColumn\": {},\n                  \"startLine\": {}\n                }},\n                \"artifactLocation\": {{{uri}\n                  \"uriBaseId\": \"EXECUTIONROOT\"\n                }}\n              }}\n            }}\n          ],\n          \"ruleId\": {}\n        }}",
                    q(&x.message), x.end.1, x.end.0, x.start.1, x.start.0, q(&x.rule)
                )
            })
            .collect(),
        6,
    );
    format!(
        "{{\n  \"runs\": [\n    {{\n      \"tool\": {{\n        \"driver\": {{\n          \"name\": \"cfn-lint\",\n          \"rules\": {rules_json},\n          \"version\": \"1.64.0\",\n          \"informationUri\": \"https://github.com/aws-cloudformation/cfn-lint\",\n          \"shortDescription\": {{\n            \"text\": \"Validates AWS CloudFormation templates against the resource specification and additional checks.\"\n          }}\n        }}\n      }},\n      \"results\": {results},\n      \"originalUriBaseIds\": {{\n        \"EXECUTIONROOT\": {{\n          \"description\": {{\n            \"text\": \"The directory in which cfn-lint was run.\"\n          }}\n        }}\n      }}\n    }}\n  ],\n  \"version\": \"2.1.0\",\n  \"$schema\": \"https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json\"\n}}"
    )
}
