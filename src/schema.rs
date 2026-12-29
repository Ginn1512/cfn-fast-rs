//! cfn-lint's JSON-schema engine (cfnlint/jsonschema), ported to run on the loaded template tree.
//!
//! Errors come out the way cfn-lint makes them: the same keyword (`validator`), the same path into the instance and
//! the same message, with Python's `repr()` of every value. Values follow PyYAML's YAML 1.1 rules, so an unquoted
//! `2010-09-10` is `datetime.date(2010, 9, 10)` and `0x1F` is `31`.
//!
//! What a schema keyword does depends on a [`Ctx`] (cfn-lint's `Context` plus the `FunctionFilter` switches), and the
//! filter step of cfn-lint (`_filter.py`) runs before every schema, as in the original. Keywords owned by other rules
//! (`cfnLint`, `dynamicReference`, `fn_*`) are handed to a [`Hooks`] implementation.
use crate::load::{Kind, Node, py_repr};
use crate::pyre::Regex;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------------------------------------------------
// Schema documents
// ---------------------------------------------------------------------------------------------------------------------

/// A JSON document as Python's `json.load` gives it: object key order kept, integers apart from floats.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.entries().iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn entries(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(e) => e,
            _ => &[],
        }
    }

    pub fn items(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            _ => &[],
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn num(&self) -> Option<f64> {
        match self {
            Json::Int(i) => Some(*i as f64),
            Json::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// Python truthiness, for `not aP`.
    fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::Float(f) => *f != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }
}

/// Reads one JSON document. The schemas are embedded and trusted, so errors only need to be found, not explained well.
pub fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = JsonReader { b: text.as_bytes(), i: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

struct JsonReader<'a> {
    b: &'a [u8],
    i: usize,
}

impl JsonReader<'_> {
    fn ws(&mut self) {
        while self.b.get(self.i).is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        let hit = self.b.get(self.i) == Some(&c);
        if hit {
            self.i += 1;
        }
        hit
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        let err = |i| Err(format!("bad JSON at byte {i}"));
        match self.b.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut out = Vec::new();
                if self.eat(b'}') {
                    return Ok(Json::Obj(out));
                }
                loop {
                    self.ws();
                    let Json::Str(k) = self.value()? else { return err(self.i) };
                    if !self.eat(b':') {
                        return err(self.i);
                    }
                    out.push((k, self.value()?));
                    if self.eat(b'}') {
                        return Ok(Json::Obj(out));
                    }
                    if !self.eat(b',') {
                        return err(self.i);
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut out = Vec::new();
                if self.eat(b']') {
                    return Ok(Json::Arr(out));
                }
                loop {
                    out.push(self.value()?);
                    if self.eat(b']') {
                        return Ok(Json::Arr(out));
                    }
                    if !self.eat(b',') {
                        return err(self.i);
                    }
                }
            }
            Some(b'"') => {
                self.i += 1;
                let mut s = String::new();
                loop {
                    let start = self.i;
                    while self.b.get(self.i).is_some_and(|&c| c != b'"' && c != b'\\') {
                        self.i += 1;
                    }
                    s.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?);
                    match self.b.get(self.i) {
                        Some(b'"') => {
                            self.i += 1;
                            return Ok(Json::Str(s));
                        }
                        Some(b'\\') => {
                            let e = *self.b.get(self.i + 1).ok_or("bad escape")?;
                            self.i += 2;
                            match e {
                                b'n' => s.push('\n'),
                                b't' => s.push('\t'),
                                b'r' => s.push('\r'),
                                b'b' => s.push('\x08'),
                                b'f' => s.push('\x0c'),
                                b'u' => {
                                    let mut cp = self.hex4()?;
                                    if (0xD800..0xDC00).contains(&cp) && self.b.get(self.i..self.i + 2) == Some(b"\\u") {
                                        self.i += 2;
                                        cp = 0x10000 + ((cp - 0xD800) << 10) + (self.hex4()? - 0xDC00);
                                    }
                                    s.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                }
                                c => s.push(c as char),
                            }
                        }
                        _ => return err(self.i),
                    }
                }
            }
            Some(b't') if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(Json::Bool(false))
            }
            Some(b'n') if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(Json::Null)
            }
            Some(_) => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(|c| c.is_ascii_digit() || b"+-.eE".contains(c)) {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
                if t.contains(['.', 'e', 'E']) {
                    t.parse().map(Json::Float).map_err(|_| format!("bad number {t}"))
                } else {
                    t.parse().map(Json::Int).map_err(|_| format!("bad number {t}"))
                }
            }
            None => err(self.i),
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let h = std::str::from_utf8(self.b.get(self.i..self.i + 4).ok_or("bad \\u")?).map_err(|e| e.to_string())?;
        self.i += 4;
        u32::from_str_radix(h, 16).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Python values
// ---------------------------------------------------------------------------------------------------------------------

/// A `datetime.datetime` as PyYAML builds it from a YAML 1.1 timestamp.
#[derive(Clone, Debug, PartialEq)]
pub struct DateTime {
    ymd: (i64, u32, u32),
    hms: (u32, u32, u32),
    micro: u32,
    /// Offset in seconds; `Some(0)` is `timezone.utc`.
    tz: Option<i64>,
}

/// A loaded value, as Python sees it.
#[derive(Clone, Debug)]
pub enum Py<'a> {
    None,
    Bool(bool),
    Int(i128),
    /// An integer beyond i128, kept as its decimal digits.
    BigInt(String),
    Float(f64),
    Str(Cow<'a, str>),
    Date(i64, u32, u32),
    DateTime(Box<DateTime>),
    List(Vec<Py<'a>>),
    Dict(Vec<(Py<'a>, Py<'a>)>),
}

/// Python's `repr()` of a float.
pub fn py_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exp) {
        let body = if exp >= 0 {
            let point = exp as usize + 1;
            let int = if digits.len() >= point { digits[..point].to_string() } else { format!("{digits}{}", "0".repeat(point - digits.len())) };
            let frac = if digits.len() > point { &digits[point..] } else { "0" };
            format!("{int}.{frac}")
        } else {
            format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
        };
        format!("{sign}{body}")
    } else {
        let m = if digits.len() > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { digits };
        format!("{sign}{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    }
}

fn all_digits(s: &str, radix: u32) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_digit(radix))
}

/// PyYAML's implicit int resolver (`tag:yaml.org,2002:int`) and constructor.
fn yaml_int(v: &str) -> Option<Py<'static>> {
    let (neg, body) = match v.as_bytes().first()? {
        b'-' => (true, &v[1..]),
        b'+' => (false, &v[1..]),
        _ => (false, v),
    };
    let ok = (body.starts_with("0b") && all_digits(&body[2..].replace('_', "x"), 36) && body[2..].chars().all(|c| matches!(c, '0' | '1' | '_')) && body.len() > 2)
        || (body.starts_with('0') && body.len() > 1 && body[1..].chars().all(|c| matches!(c, '0'..='7' | '_')))
        || body == "0"
        || (body.starts_with(|c: char| ('1'..='9').contains(&c)) && body.chars().all(|c| c.is_ascii_digit() || c == '_'))
        || (body.starts_with("0x") && body.len() > 2 && body[2..].chars().all(|c| c.is_ascii_hexdigit() || c == '_'))
        || sexagesimal_int(body);
    if !ok {
        return None;
    }
    let clean = body.replace('_', "");
    let parsed: Option<i128> = if clean == "0" {
        Some(0)
    } else if let Some(b) = clean.strip_prefix("0b") {
        i128::from_str_radix(b, 2).ok()
    } else if let Some(h) = clean.strip_prefix("0x") {
        i128::from_str_radix(h, 16).ok()
    } else if clean.starts_with('0') {
        i128::from_str_radix(&clean, 8).ok()
    } else if clean.contains(':') {
        clean.split(':').try_fold(0i128, |acc, p| acc.checked_mul(60)?.checked_add(p.parse::<i128>().ok()?))
    } else {
        clean.parse().ok()
    };
    Some(match parsed {
        Some(n) => Py::Int(if neg { -n } else { n }),
        // Only a long decimal can overflow here in practice; Python keeps it exact.
        None => Py::BigInt(format!("{}{}", if neg { "-" } else { "" }, clean.trim_start_matches('0'))),
    })
}

/// `[1-9][0-9_]*(?::[0-5]?[0-9])+`
fn sexagesimal_int(body: &str) -> bool {
    let mut parts = body.split(':');
    let head = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    head.starts_with(|c: char| ('1'..='9').contains(&c))
        && head.chars().all(|c| c.is_ascii_digit() || c == '_')
        && !rest.is_empty()
        && rest.iter().all(|p| base60_part(p))
}

fn base60_part(p: &str) -> bool {
    let b = p.as_bytes();
    match b.len() {
        1 => b[0].is_ascii_digit(),
        2 => (b'0'..=b'5').contains(&b[0]) && b[1].is_ascii_digit(),
        _ => false,
    }
}

/// PyYAML's implicit float resolver and constructor.
fn yaml_float(v: &str) -> Option<f64> {
    let (neg, body) = match v.as_bytes().first()? {
        b'-' => (true, &v[1..]),
        b'+' => (false, &v[1..]),
        _ => (false, v),
    };
    let signed = body.len() != v.len();
    let exp_ok = |e: &str| {
        e.is_empty() || {
            let e = &e[1..];
            e.len() > 1 && e.starts_with(['-', '+']) && all_digits(&e[1..], 10)
        }
    };
    let digits_us = |s: &str| s.chars().all(|c| c.is_ascii_digit() || c == '_');
    let split_exp = |s: &str| -> (String, String) {
        match s.find(['e', 'E']) {
            Some(i) => (s[..i].to_string(), s[i..].to_string()),
            None => (s.to_string(), String::new()),
        }
    };
    let low = body.to_ascii_lowercase();
    let ok = if [".inf", ".Inf", ".INF"].contains(&body) {
        true
    } else if [".nan", ".NaN", ".NAN"].contains(&body) {
        !signed
    } else if let Some(rest) = body.strip_prefix('.') {
        let (m, e) = split_exp(rest);
        !signed && m.starts_with(|c: char| c.is_ascii_digit()) && digits_us(&m) && exp_ok(&e)
    } else if body.starts_with(|c: char| c.is_ascii_digit()) && body.contains(':') {
        let (head, frac) = body.rsplit_once('.')?;
        let mut parts = head.split(':');
        let first = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        digits_us(first) && !rest.is_empty() && rest.iter().all(|p| base60_part(p)) && digits_us(frac)
    } else if body.starts_with(|c: char| c.is_ascii_digit()) {
        let (m, e) = split_exp(body);
        match m.split_once('.') {
            Some((i, f)) => digits_us(i) && digits_us(f) && exp_ok(&e),
            None => false,
        }
    } else {
        false
    };
    if !ok {
        return None;
    }
    let clean = low.replace('_', "");
    let x = if clean == ".inf" {
        f64::INFINITY
    } else if clean == ".nan" {
        f64::NAN
    } else if clean.contains(':') {
        clean.split(':').fold(0.0, |acc, p| acc * 60.0 + p.parse::<f64>().unwrap_or(0.0))
    } else {
        let c = if clean.ends_with('.') { format!("{clean}0") } else { clean.replace(".e", ".0e") };
        c.parse().ok()?
    };
    Some(if neg { -x } else { x })
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// PyYAML's implicit timestamp resolver: a `datetime.date`, or a `datetime.datetime` when a time is given.
fn yaml_timestamp(v: &str) -> Option<Py<'static>> {
    let b = v.as_bytes();
    if b.len() < 8 || !b[..4].iter().all(u8::is_ascii_digit) || b[4] != b'-' {
        return None;
    }
    let num = |s: &str| -> Option<u32> { (!s.is_empty() && s.len() <= 2 && all_digits(s, 10)).then(|| s.parse().ok())? };
    let year: i64 = v[..4].parse().ok()?;
    let rest = &v[5..];
    let (month, rest) = rest.split_once('-')?;
    let day_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (day, time) = rest.split_at(day_len);
    let (month, day) = (num(month)?, num(day)?);
    let valid = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month) && year >= 1;
    if time.is_empty() {
        // date only: exactly two digits for month and day
        return (v.len() == 10 && valid).then_some(Py::Date(year, month, day));
    }
    let time = time.strip_prefix(['T', 't']).map(Some).unwrap_or_else(|| {
        let t = time.trim_start_matches([' ', '\t']);
        (t.len() < time.len()).then_some(t)
    })?;
    let (hh, t) = time.split_once(':')?;
    let (mm, t) = t.split_once(':')?;
    if t.len() < 2 || !all_digits(&t[..2], 10) || mm.len() != 2 {
        return None;
    }
    let (ss, mut t) = t.split_at(2);
    let mut micro = 0;
    if let Some(f) = t.strip_prefix('.') {
        let n = f.bytes().take_while(u8::is_ascii_digit).count();
        let frac = format!("{:0<6}", &f[..n.min(6)]);
        micro = frac.parse().ok()?;
        t = &f[n..];
    }
    let t = t.trim_start_matches([' ', '\t']);
    let tz = if t.is_empty() {
        None
    } else if t == "Z" {
        Some(0)
    } else {
        let (sign, z) = t.split_at(1);
        if sign != "+" && sign != "-" {
            return None;
        }
        let (h, m) = z.split_once(':').unwrap_or((z, "00"));
        if num(h).is_none() || m.len() != 2 || !all_digits(m, 10) {
            return None;
        }
        let secs = i64::from(num(h)?) * 3600 + m.parse::<i64>().ok()? * 60;
        Some(if sign == "-" { -secs } else { secs })
    };
    let (h, mi, s) = (num(hh)?, num(mm)?, num(ss)?);
    if !valid || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(Py::DateTime(Box::new(DateTime { ymd: (year, month, day), hms: (h, mi, s), micro, tz })))
}

/// The value of a scalar, resolved the way cfn-lint's loader (PyYAML, YAML 1.1) resolves it.
pub fn scalar(value: &str, plain: bool) -> Py<'_> {
    if !plain {
        return Py::Str(Cow::Borrowed(value));
    }
    match value {
        "" | "~" | "null" | "Null" | "NULL" => return Py::None,
        "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => return Py::Bool(true),
        "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => return Py::Bool(false),
        _ => {}
    }
    // every float, int and timestamp form starts with a digit, a sign or a dot: anything else is a string, decided
    // without the three parsers (most scalars of a template are names and words)
    if !value.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.')) {
        return Py::Str(Cow::Borrowed(value));
    }
    if let Some(f) = yaml_float(value) {
        return Py::Float(f);
    }
    if let Some(i) = yaml_int(value) {
        return i;
    }
    if let Some(t) = yaml_timestamp(value) {
        return t;
    }
    Py::Str(Cow::Borrowed(value))
}

/// The whole value under a node.
pub fn py(n: &Node) -> Py<'_> {
    match &n.kind {
        Kind::Scalar { value, plain } => scalar(value, *plain),
        Kind::Seq(s) => Py::List(s.iter().map(py).collect()),
        Kind::Map(m) => Py::Dict(m.iter().map(|(k, v)| (py(k), py(v))).collect()),
    }
}

pub fn py_json(j: &Json) -> Py<'_> {
    match j {
        Json::Null => Py::None,
        Json::Bool(b) => Py::Bool(*b),
        Json::Int(i) => Py::Int(*i as i128),
        Json::Float(f) => Py::Float(*f),
        Json::Str(s) => Py::Str(Cow::Borrowed(s)),
        Json::Arr(a) => Py::List(a.iter().map(py_json).collect()),
        Json::Obj(o) => Py::Dict(o.iter().map(|(k, v)| (Py::Str(Cow::Borrowed(k)), py_json(v))).collect()),
    }
}

fn timedelta_repr(secs: i64) -> String {
    let (days, s) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    match (days, s) {
        (0, s) => format!("datetime.timedelta(seconds={s})"),
        (d, 0) => format!("datetime.timedelta(days={d})"),
        (d, s) => format!("datetime.timedelta(days={d}, seconds={s})"),
    }
}

impl Py<'_> {
    /// Python's `repr()`.
    pub fn repr(&self) -> String {
        match self {
            Py::None => "None".into(),
            Py::Bool(true) => "True".into(),
            Py::Bool(false) => "False".into(),
            Py::Int(i) => i.to_string(),
            Py::BigInt(s) => s.clone(),
            Py::Float(f) => py_float(*f),
            Py::Str(s) => py_repr(s),
            Py::Date(y, m, d) => format!("datetime.date({y}, {m}, {d})"),
            Py::DateTime(t) => {
                let (y, mo, d) = t.ymd;
                let (h, mi, s) = t.hms;
                let mut out = format!("datetime.datetime({y}, {mo}, {d}, {h}, {mi}");
                if t.micro != 0 {
                    out += &format!(", {s}, {}", t.micro);
                } else if s != 0 {
                    out += &format!(", {s}");
                }
                match t.tz {
                    Some(0) => out += ", tzinfo=datetime.timezone.utc",
                    Some(off) => out += &format!(", tzinfo=datetime.timezone({})", timedelta_repr(off)),
                    None => {}
                }
                out + ")"
            }
            Py::List(l) => format!("[{}]", l.iter().map(Py::repr).collect::<Vec<_>>().join(", ")),
            Py::Dict(d) => format!("{{{}}}", d.iter().map(|(k, v)| format!("{}: {}", k.repr(), v.repr())).collect::<Vec<_>>().join(", ")),
        }
    }

    /// Python's `str()`.
    pub fn str(&self) -> String {
        match self {
            Py::Str(s) => s.to_string(),
            Py::Date(y, m, d) => format!("{y:04}-{m:02}-{d:02}"),
            Py::DateTime(t) => {
                let (y, mo, d) = t.ymd;
                let (h, mi, s) = t.hms;
                let mut out = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}");
                if t.micro != 0 {
                    out += &format!(".{:06}", t.micro);
                }
                if let Some(off) = t.tz {
                    let a = off.abs();
                    out += &format!("{}{:02}:{:02}", if off < 0 { '-' } else { '+' }, a / 3600, a % 3600 / 60);
                }
                out
            }
            other => other.repr(),
        }
    }

    fn number(&self) -> Option<f64> {
        match self {
            Py::Bool(b) => Some(f64::from(u8::from(*b))),
            Py::Int(i) => Some(*i as f64),
            Py::BigInt(s) => s.parse().ok(),
            Py::Float(f) => Some(*f),
            _ => None,
        }
    }

    fn is_str(&self) -> bool {
        matches!(self, Py::Str(_))
    }

    /// Python's type name, as `len()` puts it in a TypeError.
    fn type_name(&self) -> &'static str {
        match self {
            Py::None => "NoneType",
            Py::Bool(_) => "bool",
            Py::Int(_) | Py::BigInt(_) => "int",
            Py::Float(_) => "float",
            Py::Str(_) => "str",
            Py::Date(..) => "datetime.date",
            Py::DateTime(_) => "datetime.datetime",
            Py::List(_) => "list",
            Py::Dict(_) => "dict",
        }
    }
}

/// Python's `==` (and dict-key identity): numbers compare across bool, int and float.
pub fn py_eq(a: &Py, b: &Py) -> bool {
    match (a, b) {
        (Py::Str(x), Py::Str(y)) => x == y,
        (Py::None, Py::None) => true,
        (Py::BigInt(x), Py::BigInt(y)) => x == y,
        (Py::Date(y, m, d), Py::Date(y2, m2, d2)) => (y, m, d) == (y2, m2, d2),
        (Py::DateTime(x), Py::DateTime(y)) => x == y,
        (Py::List(x), Py::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Py::Dict(x), Py::Dict(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| py_eq(k, k2) && py_eq(v, v2))),
        _ => match (a.number(), b.number()) {
            (Some(x), Some(y)) => x == y && !matches!((a, b), (Py::BigInt(_), _) | (_, Py::BigInt(_))),
            _ => false,
        },
    }
}

/// cfn-lint's `bool_compare`.
fn bool_compare(a: &Py, b: &Py) -> bool {
    let as_bool = |p: &Py| match p {
        Py::Str(s) => s.to_lowercase() == "true",
        Py::Bool(b) => *b,
        _ => false,
    };
    as_bool(a) == as_bool(b)
}

/// cfn-lint's `_utils.equal`: JSON-schema equality, with CloudFormation's "true"/"false" strings.
/// `unbooled` marks a side that went through `unbool`, which turns True and False into private objects.
pub fn equal(a: &Py, b: &Py) -> bool {
    let bs = |p: &Py| matches!(p, Py::Bool(_) | Py::Str(_));
    if bs(a) && bs(b) {
        let tf = |p: &Py| matches!(p, Py::Str(s) if matches!(s.to_lowercase().as_str(), "true" | "false"));
        if tf(a) || tf(b) || matches!(a, Py::Bool(_)) || matches!(b, Py::Bool(_)) {
            return bool_compare(a, b);
        }
    }
    if a.is_str() || b.is_str() {
        return a.str() == b.str();
    }
    match (a, b) {
        (Py::List(x), Py::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equal(p, q)),
        (Py::Dict(x), Py::Dict(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.iter().find(|(k2, _)| py_eq(k, k2)).is_some_and(|(_, v2)| equal(v, v2)))
        }
        (Py::Bool(x), Py::Bool(y)) => x == y,
        (Py::Bool(_), _) | (_, Py::Bool(_)) => false,
        _ => py_eq(a, b),
    }
}

/// `enum` after `unbool`: True and False only equal themselves.
fn equal_unbool(a: &Py, b: &Py) -> bool {
    match (a, b) {
        (Py::Bool(x), Py::Bool(y)) => x == y,
        (Py::Bool(_), _) | (_, Py::Bool(_)) => false,
        _ => equal(a, b),
    }
}

/// Python's `float(str)`.
pub fn py_float_parse(s: &str) -> Option<f64> {
    let t = s.trim_matches(|c: char| c.is_whitespace());
    let (neg, body) = match t.as_bytes().first()? {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let low = body.to_ascii_lowercase();
    let x = match low.as_str() {
        "inf" | "infinity" => f64::INFINITY,
        "nan" => f64::NAN,
        _ => {
            // underscores only between digits
            let b = body.as_bytes();
            if b.iter().enumerate().any(|(i, &c)| c == b'_' && !(i > 0 && b[i - 1].is_ascii_digit() && b.get(i + 1).is_some_and(u8::is_ascii_digit))) {
                return None;
            }
            let clean = body.replace('_', "");
            if !clean.bytes().all(|c| c.is_ascii_digit() || b".eE+-".contains(&c)) || !clean.bytes().any(|c| c.is_ascii_digit()) {
                return None;
            }
            clean.parse().ok()?
        }
    };
    Some(if neg { -x } else { x })
}

/// Python's `int(str)` succeeds.
fn py_int_parses(s: &str) -> bool {
    let t = s.trim_matches(|c: char| c.is_whitespace());
    let body = t.strip_prefix(['-', '+']).unwrap_or(t);
    let b = body.as_bytes();
    !b.is_empty() && b[0].is_ascii_digit() && b[b.len() - 1].is_ascii_digit() && b.windows(2).all(|w| w[0].is_ascii_digit() || w[1].is_ascii_digit()) && b.iter().all(|c| c.is_ascii_digit() || *c == b'_')
}

// ---------------------------------------------------------------------------------------------------------------------
// difflib.SequenceMatcher(a, b).ratio()
// ---------------------------------------------------------------------------------------------------------------------

/// `difflib.SequenceMatcher(None, a, b).ratio()`, the "Did you mean" test of additionalProperties.
pub fn ratio(a: &str, b: &str) -> f64 {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (la, lb) = (a.len(), b.len());
    if la + lb == 0 {
        return 1.0;
    }
    // b2j: positions of each element of b (b is a schema key, far below difflib's 200-element autojunk size,
    // but the heuristic is kept so long keys behave like the original)
    let mut b2j: Vec<(char, Vec<usize>)> = Vec::new();
    for (j, c) in b.iter().enumerate() {
        match b2j.iter_mut().find(|(x, _)| x == c) {
            Some((_, v)) => v.push(j),
            None => b2j.push((*c, vec![j])),
        }
    }
    if lb >= 200 {
        let ntest = lb / 100 + 1;
        b2j.retain(|(_, v)| v.len() <= ntest);
    }
    let longest = |alo: usize, ahi: usize, blo: usize, bhi: usize| -> (usize, usize, usize) {
        let (mut bi, mut bj, mut bs) = (alo, blo, 0);
        // j2len[j + 1]: length of the match ending at a[i - 1], b[j]
        let mut j2len = vec![0usize; lb + 1];
        for (i, ch) in a.iter().enumerate().take(ahi).skip(alo) {
            let mut next = vec![0usize; lb + 1];
            for &j in b2j.iter().find(|(x, _)| x == ch).map(|(_, v)| v.as_slice()).unwrap_or(&[]) {
                if j < blo {
                    continue;
                }
                if j >= bhi {
                    break;
                }
                let k = j2len[j] + 1;
                next[j + 1] = k;
                if k > bs {
                    (bi, bj, bs) = (i + 1 - k, j + 1 - k, k);
                }
            }
            j2len = next;
        }
        while bi > alo && bj > blo && a[bi - 1] == b[bj - 1] {
            (bi, bj, bs) = (bi - 1, bj - 1, bs + 1);
        }
        while bi + bs < ahi && bj + bs < bhi && a[bi + bs] == b[bj + bs] {
            bs += 1;
        }
        (bi, bj, bs)
    };
    let mut queue = vec![(0, la, 0, lb)];
    let mut matches = 0;
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = longest(alo, ahi, blo, bhi);
        if k > 0 {
            matches += k;
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    2.0 * matches as f64 / (la + lb) as f64
}

// ---------------------------------------------------------------------------------------------------------------------
// Instances, paths, errors
// ---------------------------------------------------------------------------------------------------------------------

/// A value being validated. `flat` is cfn-lint's scenario instance (`build_instance_from_scenario`): the keys or items
/// whose value is null are left out at this level, which is what `required`, `minProperties` and the other "group"
/// keywords see.
#[derive(Clone, Copy)]
pub struct Inst<'t> {
    pub node: &'t Node,
    pub flat: bool,
    /// With `flat`: `{"Ref": "AWS::NoValue"}` is left out too (when `Ref` is among the context's functions).
    pub novalue: bool,
    /// The condition scenario (`build_instance_from_scenario`): the root whose `direct_conditions` number the
    /// conditions, the bits (bit i set = condition i true) and the mask of the conditions it pins. With `flat` its
    /// `Fn::If`s are resolved; without, the value is under the scenario but kept as written (see [`Inst::child`]).
    pub scenario: Option<(&'t Node, u32, u32)>,
}

/// `{"Ref": "AWS::NoValue"}`.
pub fn is_novalue(n: &Node) -> bool {
    let e = n.entries();
    e.len() == 1 && matches!(py(&e[0].0), Py::Str(k) if k == "Ref") && matches!(py(&e[0].1), Py::Str(v) if v == "AWS::NoValue")
}

/// cfn-lint's `get_conditions_from_property` is not empty: an `Fn::If` used directly in the value (or, at the root,
/// in one of its entries), whose scenarios cfn-lint builds one by one.
fn has_conditions(n: &Node, root: bool) -> bool {
    match &n.kind {
        Kind::Seq(items) => items.iter().any(|v| has_conditions(v, false)),
        Kind::Map(m) => {
            if m.len() == 1 && matches!(py(&m[0].0), Py::Str(k) if k == "Fn::If") {
                let args = m[0].1.items();
                return m[0].1.is_seq() && args.len() == 3 && matches!(py(&args[0]), Py::Str(_));
            }
            root && m.iter().any(|(_, v)| has_conditions(v, false))
        }
        _ => false,
    }
}

/// `Fn::If` as cfn-lint's scenario code reads it: `(condition, value if true, value if false)`.
fn fn_if_parts(n: &Node) -> Option<(&str, &Node, &Node)> {
    let m = n.entries();
    if m.len() != 1 || !matches!(py(&m[0].0), Py::Str(k) if k == "Fn::If") {
        return None;
    }
    match (&m[0].1.kind, py(m[0].1.items().first()?)) {
        (Kind::Seq(a), Py::Str(Cow::Borrowed(c))) if a.len() == 3 => Some((c, &a[1], &a[2])),
        _ => None,
    }
}

/// `get_conditions_from_property`: the conditions of the `Fn::If`s used directly in a value, in order.
fn direct_conditions<'a>(n: &'a Node, root: bool, out: &mut Vec<&'a str>) {
    if let Some((c, t, f)) = fn_if_parts(n) {
        if !out.contains(&c) {
            out.push(c);
        }
        direct_conditions(t, root, out);
        direct_conditions(f, root, out);
        return;
    }
    match &n.kind {
        Kind::Seq(items) => items.iter().for_each(|v| direct_conditions(v, false, out)),
        Kind::Map(m) if root && !(m.len() == 1 && matches!(py(&m[0].0), Py::Str(k) if k == "Fn::If")) => m.iter().for_each(|(_, v)| direct_conditions(v, false, out)),
        _ => {}
    }
}

/// `get_conditions_from_property` as cfn-lint builds it: a Python set grown by `add` and `union`, whose iteration
/// order is the order `_build_conditions` zips with `itertools.product` (09/12 order check: lot 207 lo/002832).
fn py_conditions(n: &Node, root: bool) -> crate::pyhash::PySet {
    let mut r = crate::pyhash::PySet::with_seed(crate::pyhash::seed());
    if let Some((c, t, f)) = fn_if_parts(n) {
        r.add(c);
        r = r.union(&py_conditions(t, root));
        return r.union(&py_conditions(f, root));
    }
    match &n.kind {
        Kind::Seq(items) => {
            for v in items {
                r = r.union(&py_conditions(v, false));
            }
        }
        Kind::Map(m) if root && !(m.len() == 1 && matches!(py(&m[0].0), Py::Str(k) if k == "Fn::If")) => {
            for (_, v) in m {
                r = r.union(&py_conditions(v, false));
            }
        }
        _ => {}
    }
    r
}

fn is_null(n: &Node) -> bool {
    matches!(&n.kind, Kind::Scalar { value, plain: true } if matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL"))
}

impl<'t> Inst<'t> {
    pub fn of(node: &'t Node) -> Self {
        Inst { node, flat: false, novalue: false, scenario: None }
    }

    pub fn entries(&self) -> Vec<&'t (Node, Node)> {
        self.node.entries().iter().filter(|(_, v)| !self.flat || self.pick(v).is_some()).collect()
    }

    pub fn items(&self) -> Vec<&'t Node> {
        if !self.flat {
            return self.node.items().iter().collect();
        }
        self.node.items().iter().filter_map(|v| self.pick(v)).collect()
    }

    /// A value as `build_instance_from_scenario` leaves it: the scenario's `Fn::If` resolved, `None` when dropped.
    fn pick(&self, v: &'t Node) -> Option<&'t Node> {
        if let (Some((root, bits, mask)), Some((name, t, f))) = (self.scenario, fn_if_parts(v)) {
            let mut names = Vec::new();
            direct_conditions(root, true, &mut names);
            if let Some(i) = names.iter().position(|n| *n == name).filter(|i| mask >> i & 1 == 1) {
                return self.pick(if bits >> i & 1 == 1 { t } else { f });
            }
        }
        (!is_null(v) && !(self.novalue && is_novalue(v))).then_some(v)
    }

    /// A value inside this one, as the scenario instance holds it: `build_instance_from_scenario` goes on down lists,
    /// anything else stays as written (with or without conditions: `None` items go from nested lists too, and the
    /// paths count the items that are left); below a scenario every value keeps it (the context pins its conditions).
    pub fn child(&self, v: &'t Node) -> Inst<'t> {
        if self.scenario.is_none() && !self.flat {
            return Inst::of(v);
        }
        let node = if self.flat { self.pick(v).unwrap_or(v) } else { v };
        let flat = self.flat && node.is_seq();
        Inst { node, flat, novalue: flat && self.novalue, scenario: self.scenario }
    }

    pub fn is_map(&self) -> bool {
        self.node.is_map()
    }

    pub fn is_seq(&self) -> bool {
        self.node.is_seq()
    }

    pub fn py(&self) -> Py<'t> {
        if !self.flat {
            return py(self.node);
        }
        match &self.node.kind {
            Kind::Map(_) => Py::Dict(self.entries().into_iter().map(|(k, v)| (py(k), self.child(v).py())).collect()),
            Kind::Seq(_) => Py::List(self.items().into_iter().map(|n| self.child(n).py()).collect()),
            _ => py(self.node),
        }
    }

    /// The scalar value, without building lists or dicts.
    fn scalar(&self) -> Option<Py<'t>> {
        match &self.node.kind {
            Kind::Scalar { value, plain } => Some(scalar(value, *plain)),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&'t str> {
        match self.scalar() {
            Some(Py::Str(Cow::Borrowed(s))) => Some(s),
            _ => None,
        }
    }

    /// `key in instance`.
    pub fn has(&self, key: &Py) -> bool {
        self.entries().iter().any(|(k, _)| py_eq(&py(k), key))
    }
}

/// One step of a path into the template: a mapping entry (its key carries the position) or a list index.
#[derive(Clone, Copy, Debug)]
pub enum Seg<'t> {
    Key(&'t (Node, Node)),
    Index(usize),
}

/// Where cfn-lint can point at a key: only keys loaded as strings carry a position, and the keys that short-form
/// tags create (`!Equals x` -> `{"Fn::Equals": x}`) are plain strings without one. Those share their value's span.
pub fn key_position(entry: &(Node, Node)) -> Option<(crate::load::Pos, crate::load::Pos)> {
    let (k, v) = entry;
    let synthesized = (k.start == v.start && k.end == v.end) || k.start == crate::load::Pos::default();
    (matches!(py(k), Py::Str(_)) && !synthesized).then_some((k.start, k.end))
}

impl Seg<'_> {
    pub fn is(&self, s: &str) -> bool {
        matches!(self, Seg::Key((k, _)) if k.as_str() == Some(s) && matches!(py(k), Py::Str(_)))
    }

    fn py(&self) -> Py<'_> {
        match self {
            Seg::Key((k, _)) => py(k),
            Seg::Index(i) => Py::Int(*i as i128),
        }
    }
}

/// cfn-lint's `ValidationError`, with the fields the rules read.
#[derive(Clone, Debug)]
pub struct VError<'t> {
    pub message: String,
    /// The schema keyword that produced the error (`validator` in cfn-lint).
    pub keyword: Option<String>,
    pub path: VecDeque<Seg<'t>>,
    pub schema_path: VecDeque<String>,
    pub rule: Option<&'static str>,
    pub unknown: bool,
    pub context: Vec<VError<'t>>,
    /// `_matches_type()`: the instance has the type its schema asks for (read by `best_match`).
    pub matches_type: bool,
    /// `path_override` (cfnGather's remote entries): the finding's path from the template root once `path` is not empty.
    pub path_override: Option<Box<[Seg<'t>]>>,
    /// Last path steps that json shows but that point at nothing with a position: cfn-lint's `deque([fn.name, 0])`
    /// on a `!GetAtt a.b` whose parts carry no mark, its index (or `None`) on a string value, E3060's doubled path.
    pub json_tail: Vec<crate::rules::PathSeg>,
    /// The same under a `path_override` (W1019 and W1020 of a two-item `Fn::Sub` inside a list item).
    pub json_below_override: Vec<crate::rules::PathSeg>,
}

impl<'t> VError<'t> {
    pub fn new(message: impl Into<String>) -> Self {
        VError { message: message.into(), keyword: None, path: VecDeque::new(), schema_path: VecDeque::new(), rule: None, unknown: false, context: Vec::new(), matches_type: false, path_override: None, json_tail: Vec::new(), json_below_override: Vec::new() }
    }

    fn at(mut self, seg: Seg<'t>) -> Self {
        self.path.push_back(seg);
        self
    }

    fn unknown(message: impl Into<String>) -> Self {
        VError { unknown: true, ..VError::new(message) }
    }

    /// `_is_warning_or_info`: a rule that is no error, or a keyword W2030, W2031 or W3034 takes over for a value that
    /// comes from `Parameters`.
    pub fn is_warning(&self, ctx: &Ctx) -> bool {
        self.rule.is_some_and(|r| !r.starts_with('E')) || (ctx.swaps & SWAP_PARAMETER_VALUE != 0 && self.keyword.as_deref().is_some_and(|k| PARAMETER_KEYWORDS.contains(&k)))
    }
}

/// How deep (`Ctx::path`) the schema walk goes, with how many keys: below where cfn-lint's own walk runs out of frames.
pub const MAX_WALK: usize = 180;
pub const MAX_WALK_KEYS: usize = 120;

/// How deep the path was where conditions were pinned, and the pins there.
pub type Assumed = (usize, Pins);

/// `Conditions._pins` and `_hard_pins`: what the conditions are pinned to, and which of those are facts (a resource's
/// `Condition`, an `Fn::If` branch) rather than the scenario being tried.
#[derive(Clone, Default)]
pub struct Pins {
    pub all: Vec<(String, bool)>,
    pub hard: Vec<(String, bool)>,
}

/// cfn-lint's `Context` and `FunctionFilter` switches that the keywords read.
#[derive(Clone)]
pub struct Ctx<'t> {
    /// `context.path.path`: keys and indexes from the template root.
    pub path: Vec<Seg<'t>>,
    /// `context.path.cfn_path`: the same with `*` for names and indexes; what `cfnLint` keywords are matched on.
    pub cfn_path: Vec<std::rc::Rc<str>>,
    /// Intrinsic functions allowed here. cfn-lint starts every template with `["Fn::Transform"]`; only `cfnContext`
    /// (resource schemas, not ported yet) widens it.
    pub functions: Vec<&'static str>,
    pub strict_types: bool,
    pub unresolvable: bool,
    pub add_cfn_lint_keyword: bool,
    pub validate_dynamic_references: bool,
    /// Keyword validators that rules swapped in on the way here ([`SWAP_RESOURCES`], [`SWAP_PROPERTIES`]): cfn-lint's
    /// `extend(validators=...)` keeps the swaps of the validator it extends, so they reach every rule called below.
    pub swaps: u8,
    /// The length of `path` where the innermost condition scenario was built, and every condition pinned there
    /// (`Conditions.evolve(assumed=True)`): read by `rules_resources::context_pins`.
    pub assumed: Option<std::rc::Rc<Assumed>>,
}

/// Stands for the group keywords of a value whose `Fn::If` scenarios are not built (see `filter`).
const SCENARIOS: &str = "$cfnrsScenarios";

/// E3001's validators: `maxProperties` and `propertyNames` off, `patternProperties` adds the `cfnLint` keyword again.
pub const SWAP_RESOURCES: u8 = 1;
/// E3002's child rules: `type` (E3012), `maxLength`/`minLength` (E3033), `uniqueItems` (E3037).
pub const SWAP_PROPERTIES: u8 = 2;
/// `CfnLintJsonSchema.validate` puts the plain `cfn_type` back (`validators={"type": cfn_type}`): inside a rule's own
/// schema E3012's two exceptions no longer apply, so a packaged path is a string again and fails `type: object`.
pub const SWAP_PLAIN_TYPE: u8 = 4;
/// E6001's `_pattern_properties`: `patternProperties` adds the `cfnLint` keyword again (nothing else changes).
pub const SWAP_PATTERN_LINT: u8 = 8;
/// The value checked comes from `Parameters` (`context.path.value_path`): `enum`, `pattern` and the ranges are then the
/// warnings W2030, W2031 and W3034, which leave a branch of an `anyOf` valid.
pub const SWAP_PARAMETER_VALUE: u8 = 16;
/// `Policy._unique_named_sids` (E3510, E3530): `uniqueKeys` takes any number of statements with an empty `Sid`.
pub const SWAP_NAMED_SIDS: u8 = 32;
/// A value a `Ref` resolved to: `FunctionFilter.filter` sees `Ref` in its path and looks for no pseudo-parameter there.
pub const SWAP_IN_REF: u8 = 64;
/// The keywords those three rules take over.
pub const PARAMETER_KEYWORDS: [&str; 7] = ["pattern", "enum", "enumCaseInsensitive", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"];

/// cfn-lint's `TEMPLATED_PROPERTY_CFN_PATHS`: properties that `aws cloudformation package` fills in from a local path.
const TEMPLATED: [&str; 12] = [
    "Resources/AWS::ApiGateway::RestApi/Properties/BodyS3Location",
    "Resources/AWS::Lambda::Function/Properties/Code",
    "Resources/AWS::Lambda::LayerVersion/Properties/Content",
    "Resources/AWS::ElasticBeanstalk::ApplicationVersion/Properties/SourceBundle",
    "Resources/AWS::StepFunctions::StateMachine/Properties/DefinitionS3Location",
    "Resources/AWS::AppSync::GraphQLSchema/Properties/DefinitionS3Location",
    "Resources/AWS::AppSync::Resolver/Properties/RequestMappingTemplateS3Location",
    "Resources/AWS::AppSync::Resolver/Properties/ResponseMappingTemplateS3Location",
    "Resources/AWS::AppSync::FunctionConfiguration/Properties/RequestMappingTemplateS3Location",
    "Resources/AWS::AppSync::FunctionConfiguration/Properties/ResponseMappingTemplateS3Location",
    "Resources/AWS::CloudFormation::Stack/Properties/TemplateURL",
    "Resources/AWS::CodeCommit::Repository/Properties/Code/S3",
];

impl Ctx<'_> {
    /// The context cfn-lint creates for a template (`create_context_for_template`).
    pub fn template() -> Self {
        Ctx {
            path: Vec::new(),
            cfn_path: Vec::new(),
            functions: vec!["Fn::Transform"],
            strict_types: true,
            unresolvable: false,
            add_cfn_lint_keyword: true,
            validate_dynamic_references: true,
            swaps: 0,
            assumed: None,
        }
    }
}

/// Keywords that belong to other rules: cfn-lint wires them in from child rules (`rule_set`).
pub trait Hooks {
    /// The `cfnLint` keyword: every rule registered for `keyword` (a `cfn_path` such as `Resources/*/DependsOn`).
    fn cfn_lint<'t>(&self, keyword: &str, inst: Inst<'t>, ctx: &Ctx<'t>) -> Vec<VError<'t>>;
    /// The template's condition names (`context.conditions`), `None` when not known: `Fn::If` is then not checked.
    fn conditions(&self) -> Option<Vec<String>> {
        None
    }
    /// The satisfiable scenarios of `names` where `ctx` is (bit i set = `names[i]` true), in `itertools.product`
    /// order; `None` when cfn-lint's solver is not ported for them.
    fn scenarios(&self, _names: &[&str], _ctx: &Ctx) -> Option<Vec<u32>> {
        None
    }
    /// E1020 `Ref.ref` on a `{"Ref": ...}` where `Ref` is allowed; `types` is `resolve_type` of its schema.
    fn fn_ref<'t>(&self, _types: &[String], _inst: Inst<'t>) -> Vec<VError<'t>> {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The validator
// ---------------------------------------------------------------------------------------------------------------------

const ALL_TYPES: [&str; 6] = ["array", "boolean", "integer", "number", "object", "string"];
/// A keyword cfn-lint's `_filter_schemas` validates on the scenario instance.
pub(crate) fn is_group(k: &str) -> bool {
    GROUP.contains(&k)
}

const GROUP: [&str; 14] = [
    "dependencies",
    "dependentExcluded",
    "dependentRequired",
    "else",
    "if",
    "maxItems",
    "maxProperties",
    "minItems",
    "minProperties",
    "required",
    "requiredOr",
    "requiredXor",
    "then",
    "uniqueItems",
];
const PSEUDOPARAMS: [&str; 8] =
    ["AWS::NoValue", "AWS::AccountId", "AWS::Partition", "AWS::Region", "AWS::StackId", "AWS::StackName", "AWS::URLSuffix", "AWS::NotificationARNs"];
pub const FUNCTIONS: [&str; 18] = [
    "Fn::Base64",
    "Fn::Cidr",
    "Fn::Contains",
    "Fn::FindInMap",
    "Fn::ForEach::[a-zA-Z0-9]+",
    "Fn::GetAtt",
    "Fn::GetAZs",
    "Fn::GetStackOutput",
    "Fn::If",
    "Fn::ImportValue",
    "Fn::Join",
    "Fn::Length",
    "Fn::Select",
    "Fn::Split",
    "Fn::Sub",
    "Fn::ToJsonString",
    "Fn::Transform",
    "Ref",
];
const CONDITION_FUNCTIONS: [&str; 5] = ["Fn::And", "Fn::Or", "Fn::Not", "Fn::Equals", "Condition"];

pub(crate) fn dyn_ref() -> &'static (Regex, Regex) {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    R.get_or_init(|| {
        let dynamic = Regex::new("^.*{{(resolve:.+)}}.*$").expect("pattern");
        let spaces = Regex::new(r"\{\{\s+resolve\s*:\s*(?:ssm|ssm-secure|secretsmanager)\s*:").expect("pattern");
        (dynamic, spaces)
    })
}

/// cfn-lint's `ToPy(name).py`: `Fn::Transform` -> `fn_transform`.
fn to_py(name: &str) -> String {
    name.replace("::", "_").replace('-', "_").to_lowercase()
}

/// cfn-lint's `is_function`: a one-key mapping whose key names an intrinsic or condition function.
pub fn is_function<'t>(inst: &Inst<'t>) -> Option<(&'t str, &'t Node)> {
    let e = inst.entries();
    if e.len() != 1 {
        return None;
    }
    let (k, v) = e[0];
    let name = match py(k) {
        Py::Str(Cow::Borrowed(s)) => s,
        _ => return None,
    };
    (FUNCTIONS.contains(&name) || CONDITION_FUNCTIONS.contains(&name)).then_some((name, v))
}

fn ensure_list(j: &Json) -> Vec<&Json> {
    match j {
        Json::Arr(a) => a.iter().collect(),
        other => vec![other],
    }
}

/// `"x" in schema.get("type", [])`, which is a substring test when `type` is a string.
/// A schema as the keywords of one level see it: the schema itself, or some of its keys with a few replaced or added
/// (`_filter_schemas`). Borrowed, so going down a level never copies the schemas below it.
#[derive(Clone)]
enum Sch<'s> {
    Whole(&'s Json),
    Parts(Vec<(Cow<'s, str>, Cow<'s, Json>)>),
}

impl<'s> Sch<'s> {
    fn one(key: impl Into<Cow<'s, str>>, value: Cow<'s, Json>) -> Sch<'s> {
        Sch::Parts(vec![(key.into(), value)])
    }

    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Sch::Whole(j) => j.get(key),
            Sch::Parts(p) => p.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_ref()),
        }
    }

    fn len(&self) -> usize {
        match self {
            Sch::Whole(j) => j.entries().len(),
            Sch::Parts(p) => p.len(),
        }
    }

    fn at(&self, i: usize) -> (&str, &Json) {
        match self {
            Sch::Whole(j) => {
                let (k, v) = &j.entries()[i];
                (k.as_str(), v)
            }
            Sch::Parts(p) => (p[i].0.as_ref(), p[i].1.as_ref()),
        }
    }

    /// `Json::with`: the key keeps its place when it is there already.
    fn set(&mut self, key: &'static str, value: Json) {
        let Sch::Parts(p) = self else { return };
        match p.iter().position(|(k, _)| k == key) {
            Some(i) => p[i].1 = Cow::Owned(value),
            None => p.push((Cow::Borrowed(key), Cow::Owned(value))),
        }
    }

    fn to_json(&self) -> Json {
        Json::Obj((0..self.len()).map(|i| self.at(i)).map(|(k, v)| (k.to_string(), v.clone())).collect())
    }
}

fn type_mentions(schema: &Sch, t: &str) -> bool {
    match schema.get("type") {
        Some(Json::Str(s)) => s.contains(t),
        Some(Json::Arr(a)) => a.iter().any(|x| x.as_str() == Some(t)),
        _ => false,
    }
}

pub struct Validator<'s, 'h> {
    /// The document `$ref` resolves in.
    pub root: &'s Json,
    pub hooks: &'h dyn Hooks,
}

type Errors<'t> = Vec<VError<'t>>;

/// A keyword raised: cfn-lint turns the exception into one error (`Exception '...' raised while validating 'k'`).
struct Raised(String);

impl<'s, 'h> Validator<'s, 'h> {
    pub fn new(root: &'s Json, hooks: &'h dyn Hooks) -> Self {
        Validator { root, hooks }
    }

    /// `is_type` with cfn-lint's type checker.
    pub fn is_type(inst: &Inst, t: &str) -> bool {
        match &inst.node.kind {
            Kind::Seq(_) => t == "array",
            Kind::Map(_) => t == "object",
            Kind::Scalar { .. } => Self::py_is_type(&inst.scalar().unwrap_or(Py::None), t),
        }
    }

    fn py_is_type(p: &Py, t: &str) -> bool {
        match t {
            "array" => matches!(p, Py::List(_)),
            "boolean" => matches!(p, Py::Bool(_)),
            "integer" => matches!(p, Py::Int(_) | Py::BigInt(_)) || matches!(p, Py::Float(f) if f.is_finite() && f.fract() == 0.0),
            "object" => matches!(p, Py::Dict(_)),
            "null" => matches!(p, Py::None),
            "number" => matches!(p, Py::Int(_) | Py::BigInt(_) | Py::Float(_)),
            "string" => matches!(p, Py::Str(_)),
            "date" => matches!(p, Py::Date(..) | Py::DateTime(_)),
            _ => false,
        }
    }

    /// `_raw_type`: the lenient check used when `strict_types` is off (a string can be a number, and so on).
    fn raw_type(inst: &Inst, t: &str) -> bool {
        if matches!(t, "object" | "array" | "null") || Self::is_type(inst, "null") {
            return Self::is_type(inst, t);
        }
        let p = inst.scalar();
        match t {
            "string" => !inst.is_map() && !inst.is_seq(),
            "number" => match &p {
                Some(Py::Bool(_)) | None => false,
                Some(Py::Str(s)) => py_float_parse(s).is_some(),
                Some(p) => p.number().is_some(),
            },
            "integer" => match &p {
                Some(Py::Bool(_)) | None => false,
                Some(Py::Str(s)) => py_int_parses(s),
                Some(Py::Float(f)) => f.is_finite(),
                Some(p) => p.number().is_some(),
            },
            "boolean" => matches!(&p, Some(Py::Bool(_))) || matches!(&p, Some(Py::Str(s)) if matches!(s.as_ref(), "true" | "True" | "TRUE" | "false" | "False" | "FALSE")),
            _ => false,
        }
    }

    pub fn descend<'t>(&self, inst: Inst<'t>, schema: &Json, ctx: &Ctx<'t>, path: Option<Seg<'t>>, schema_path: Option<String>, property: Option<&str>) -> Errors<'t> {
        // cfn-lint's validators run out of Python frames 185-240 collections deep when most of them are mappings or
        // functions (they report "Exception 'maximum recursion depth exceeded' raised while validating ...", not
        // ported) and nothing past that point, while 244 sequences pass: here the walk stops 180 deep once 120 of the
        // steps are keys (tests/nesting; 0 extra on 815 deep templates)
        if ctx.path.len() >= MAX_WALK && ctx.path.iter().filter(|p| matches!(p, Seg::Key(_))).count() >= MAX_WALK_KEYS {
            return Vec::new();
        }
        let mut c = ctx.clone();
        c.path.extend(path);
        c.cfn_path.extend(property.map(std::rc::Rc::from));
        let mut errs = self.iter_errors(inst, schema, &c);
        for e in &mut errs {
            if let Some(p) = path {
                e.path.push_front(p);
            }
            if let Some(s) = &schema_path {
                e.schema_path.push_front(s.clone());
            }
        }
        errs
    }

    pub fn iter_errors<'t>(&self, inst: Inst<'t>, schema: &Json, ctx: &Ctx<'t>) -> Errors<'t> {
        match schema {
            Json::Bool(true) => return Vec::new(),
            Json::Bool(false) => {
                let mut e = VError::new(format!("False schema does not allow {}", inst.py().repr()));
                e.keyword = Some(String::new());
                return vec![e];
            }
            Json::Obj(_) => {}
            _ => return Vec::new(),
        }
        let mut out = Vec::new();
        for (inst, sch, ctx) in self.filter(inst, schema, ctx) {
            for i in 0..sch.len() {
                let (k, v) = sch.at(i);
                let (errs, raised) = self.keyword(k, v, inst, &sch, &ctx);
                let custom = sch.get("message").and_then(|m| m.get(k)).and_then(Json::as_str);
                for mut e in errs.into_iter().chain(raised.map(|Raised(m)| {
                    let mut e = VError::new(format!("Exception {} raised while validating {}", py_repr(&m), py_repr(k)));
                    e.keyword = Some(k.to_string());
                    // `fn_if` is the keyword of E1028, inside another rule's schema too (Linux lot 3013 lo/005061)
                    if k == "fn_if" {
                        e.rule = Some("E1028");
                    }
                    e
                })) {
                    if let Some(m) = custom {
                        e.message = m.to_string();
                    }
                    if e.keyword.is_none() {
                        e.keyword = Some(k.to_string());
                        e.matches_type = sch.get("type").is_some_and(|t| ensure_list(t).iter().any(|t| t.as_str().is_some_and(|t| Self::is_type(&inst, t))));
                    }
                    if k != "if" && k != "$ref" {
                        e.schema_path.push_front(k.to_string());
                    }
                    out.push(e);
                }
            }
        }
        out
    }

    /// cfn-lint's `FunctionFilter.filter`: which (instance, schema, context) triples the keywords run on.
    fn filter<'t, 'j>(&self, inst: Inst<'t>, schema: &'j Json, ctx: &Ctx<'t>) -> Vec<(Inst<'t>, Sch<'j>, Ctx<'t>)> {
        let one = |s: Sch<'j>| vec![(inst, s, ctx.clone())];
        if schema.get("cfnContext").is_some() {
            return one(Sch::Whole(schema));
        }
        if let Some(s) = inst.as_str() {
            let description = ctx.path.len() == 1 && ctx.path[0].is("Description");
            let (dynamic, spaces) = dyn_ref();
            if ctx.validate_dynamic_references && !description {
                if dynamic.search(s) {
                    let in_function = ctx.path.iter().any(|p| FUNCTIONS.iter().any(|f| *f != "Fn::If" && p.is(f)));
                    return if in_function { Vec::new() } else { one(Sch::one("dynamicReference", Cow::Borrowed(schema))) };
                } else if spaces.search(s) {
                    return one(Sch::one("dynamicReferenceSpaces", Cow::Borrowed(schema)));
                }
            }
            if PSEUDOPARAMS.contains(&s) && ctx.swaps & SWAP_IN_REF == 0 && !ctx.path.iter().any(|p| p.is("Ref")) {
                return one(Sch::one("rawPseudoParameter", Cow::Borrowed(schema)));
            }
        }
        if ctx.functions.is_empty() {
            return one(Sch::Whole(schema));
        }
        let (standard, group) = self.split(schema, ctx);
        let mut out = Vec::new();
        if let Some(group) = group.filter(|g| !g.is_empty()) {
            // cfn-lint's `evolve_from_instance`: one instance per scenario of the conditions used directly here, its
            // `Fn::If`s resolved and `{"Ref": "AWS::NoValue"}` dropped (with Fn::If and Ref among the functions), for
            // every group keyword. A scenario instance found again has only conditions it cannot pin: it stays as it
            // is. A value below a scenario enumerates its own conditions under the pins assumed there. Unknown where the
            // solver is not ported: composite keywords give up on it.
            let (fn_if, novalue) = (ctx.functions.contains(&"Fn::If"), ctx.functions.contains(&"Ref"));
            let resolved = inst.flat && inst.scenario.is_some();
            if fn_if && !resolved && has_conditions(inst.node, true) {
                let mut names = Vec::new();
                direct_conditions(inst.node, true, &mut names);

                let found = if self.hooks.conditions().is_none() || inst.scenario.is_some() && ctx.assumed.is_none() {
                    None
                } else {
                    crate::rules_resources::context_scenarios(&names, ctx).or_else(|| Some(self.hooks.scenarios(&names, ctx).filter(|_| ctx.assumed.is_none())?.into_iter().map(|b| (b, u32::MAX)).collect()))
                };
                // `_build_conditions` zips `itertools.product([True, False])` with the conditions in the order of
                // their Python set (bit i of a scenario stays `names[i]`, document order): visit them in that order
                let order: Vec<String> = py_conditions(inst.node, true).iter().map(str::to_string).collect();
                let found = found.map(|mut list| {
                    if order.len() == names.len() {
                        let n = names.len();
                        let rank = |bits: u32, mask: u32| -> u32 {
                            order.iter().enumerate().fold(0, |acc, (j, name)| {
                                let i = names.iter().position(|x| x == name).unwrap_or(0);
                                let falsy = mask >> i & 1 == 1 && bits >> i & 1 == 0;
                                acc | u32::from(falsy) << (n - 1 - j)
                            })
                        };
                        list.sort_by_key(|&(bits, mask)| rank(bits, mask));
                    }
                    list
                });
                match found {
                    Some(list) => {
                        let group = Sch::Parts(group);
                        for (bits, mask) in list {
                            let s = Inst { node: inst.node, flat: true, novalue, scenario: Some((inst.node, bits, mask)) };
                            if let Some(node) = s.pick(inst.node) {
                                let pinned = (0..names.len()).filter(|i| mask >> i & 1 == 1).map(|i| (names[i], bits >> i & 1 == 1));
                                out.push((Inst { node, ..s }, group.clone(), crate::rules_resources::assume(ctx, pinned)));
                            }
                        }
                    }
                    None => out.push((inst, Sch::one(SCENARIOS, Cow::Owned(Json::Bool(true))), ctx.clone())),
                }
            } else if resolved {
                out.push((inst, Sch::Parts(group), ctx.clone()));
            } else if !is_null(inst.node) && !(novalue && is_novalue(inst.node)) {
                out.push((Inst { node: inst.node, flat: true, novalue, scenario: inst.scenario }, Sch::Parts(group), ctx.clone()));
            }
        }
        if let Some((name, _)) = is_function(&inst).filter(|(name, _)| ctx.functions.contains(name)) {
            out.push((inst, Sch::one(to_py(name), Cow::Owned(standard.to_json())), ctx.clone()));
            return out;
        }
        out.push((inst, standard, ctx.clone()));
        out
    }

    /// cfn-lint's `_filter_schemas`: group keywords apart, and the implicit `cfnLint`, `patternProperties`, `items`.
    #[allow(clippy::type_complexity)]
    fn split<'j>(&self, schema: &'j Json, ctx: &Ctx) -> (Sch<'j>, Option<Vec<(Cow<'j, str>, Cow<'j, Json>)>>) {
        if ctx.path.last().is_some_and(|p| p.is("Fn::If")) {
            return (Sch::Whole(schema), None);
        }
        let (mut standard, mut group) = (Vec::new(), Vec::new());
        for (k, v) in schema.entries() {
            if GROUP.contains(&k.as_str()) { &mut group } else { &mut standard }.push((Cow::Borrowed(k.as_str()), Cow::Borrowed(v)));
        }
        let mut standard = Sch::Parts(standard);
        if ctx.add_cfn_lint_keyword && standard.get("$ref").is_none() {
            let mut list: Vec<Json> = standard.get("cfnLint").map(|c| ensure_list(c).into_iter().cloned().collect()).unwrap_or_default();
            list.push(Json::Str(ctx.cfn_path.join("/")));
            standard.set("cfnLint", Json::Arr(list));
        }
        let all_types = || Json::Obj(vec![("type".into(), Json::Arr(ALL_TYPES.iter().map(|t| Json::Str(t.to_string())).collect()))]);
        let typed_object = standard.get("type").is_some_and(|t| ensure_list(t).iter().any(|x| x.as_str() == Some("object")));
        if typed_object && ["properties", "additionalProperties", "patternProperties"].iter().all(|p| standard.get(p).is_none()) {
            standard.set("patternProperties", Json::Obj(vec![(".*".into(), all_types())]));
        }
        if type_mentions(&standard, "array") && standard.get("items").is_none() {
            standard.set("items", all_types());
        }
        (standard, Some(group))
    }

    fn keyword<'t>(&self, k: &str, v: &Json, inst: Inst<'t>, schema: &Sch, ctx: &Ctx<'t>) -> (Errors<'t>, Option<Raised>) {
        let ok = |e: Errors<'t>| (e, None);
        let msg = |m: String| (vec![VError::new(m)], None);
        let none = || (Vec::new(), None);
        let repr = || inst.py().repr();
        let count_obj = || Self::is_type(&inst, "object").then(|| inst.entries().len());
        let count_arr = || Self::is_type(&inst, "array").then(|| inst.items().len());
        let num = |j: &Json| j.num().unwrap_or(f64::NAN);
        let jrepr = |j: &Json| py_json(j).repr();
        if ctx.swaps & SWAP_RESOURCES != 0 {
            match k {
                // E3010 (`rules/jsonschema/MaxProperties.py`); nearing the limit is I3010, not reported by default
                "maxProperties" => {
                    // cfn-lint 1.63: "has N properties, more than the limit of M" (N after the SAM transform)
                    return match count_obj().filter(|_| !crate::rules_resources::count_unknown(inst.node)) {
                        Some(n) if n as f64 > num(v) => {
                            let path: Vec<String> = ctx.path.iter().map(|p| p.py().str()).collect();
                            msg(format!("{} has {n} properties, more than the limit of {}", py_repr(&path.join("/")), jrepr(v)))
                        }
                        _ => none(),
                    };
                }
                // E3011 (`rules/jsonschema/PropertyNames.py`): each name, with its own `maxLength` message
                "propertyNames" => {
                    if !Self::is_type(&inst, "object") {
                        return none();
                    }
                    if !matches!(v, Json::Obj(_) | Json::Bool(_)) && !inst.entries().is_empty() {
                        return (Vec::new(), Some(Raised(format!("'{}' object has no attribute 'get'", crate::rules_r16::py_type(v)))));
                    }
                    let c =Ctx { swaps: ctx.swaps | SWAP_PROPERTIES, ..ctx.clone() };
                    return ok(inst.entries().into_iter().flat_map(|entry| self.descend(Inst::of(&entry.0), v, &c, Some(Seg::Key(entry)), None, None)).collect());
                }
                _ => {}
            }
        }
        if ctx.swaps & SWAP_PROPERTIES != 0 {
            match k {
                "type" if ctx.swaps & SWAP_PLAIN_TYPE != 0 => {}
                // E3012's `type`: a string where `aws cloudformation package` puts a local path is fine
                "type" if !ctx.strict_types && inst.as_str().is_some() && TEMPLATED.contains(&ctx.cfn_path.join("/").as_str()) => return none(),
                // E3012's `type` reports a value only when it has one of the JSON types (not null, not a date)
                "type" if !["object", "array", "boolean", "integer", "number", "string"].iter().any(|t| Self::is_type(&inst, t)) => return none(),
                // E3037
                "uniqueItems" => {
                    if !Self::is_type(&inst, "array") || uniq(&inst.items()) {
                        return none();
                    }
                    if !v.truthy() {
                        // I3037 (rules/resources/properties/UniqueItems.py): the same error under the child id
                        let mut e = VError::new(format!("{} has non-unique elements", repr()));
                        e.rule = Some("I3037");
                        return (vec![e], None);
                    }
                    return msg(format!("{} has non-unique elements", repr()));
                }
                // E3033: strings only (JSON text and other values are measured as serialized JSON: not ported)
                "maxLength" | "minLength" => {
                    let Some(n) = inst.as_str().filter(|_| schema.get("format").and_then(Json::as_str) != Some("json")).map(|s| s.chars().count()) else {
                        return none();
                    };
                    return if k == "maxLength" && n as f64 > num(v) {
                        msg(format!("{} is longer than {}", repr(), jrepr(v)))
                    } else if k == "minLength" && (n as f64) < num(v) {
                        msg(format!("{} is shorter than {}", repr(), jrepr(v)))
                    } else {
                        none()
                    };
                }
                _ => {}
            }
        }
        match k {
            "$ref" => {
                let Some(target) = v.as_str().and_then(|r| self.resolve(r)) else {
                    return (Vec::new(), Some(Raised(format!("Unresolvable JSON pointer: {}", py_repr(v.as_str().unwrap_or(""))))));
                };
                ok(self.descend(inst, target, ctx, None, None, None))
            }
            "additionalProperties" => self.additional_properties(v, inst, schema, ctx),
            "allOf" => {
                let c = Ctx { add_cfn_lint_keyword: false, ..ctx.clone() };
                ok(v.items().iter().enumerate().flat_map(|(i, s)| self.descend(inst, s, &c, None, Some(i.to_string()), None)).collect())
            }
            "anyOf" => {
                let c = Ctx { add_cfn_lint_keyword: false, unresolvable: true, ..ctx.clone() };
                let (mut all, mut other, mut unknown) = (Vec::new(), Vec::new(), false);
                for (i, s) in v.items().iter().enumerate() {
                    let mut errs = Vec::new();
                    for e in self.descend(inst, s, &c, None, Some(i.to_string()), None) {
                        if e.is_warning(ctx) { &mut other } else { &mut errs }.push(e);
                    }
                    if errs.iter().any(|e| e.unknown) {
                        unknown = true;
                    } else if errs.is_empty() {
                        return none();
                    } else {
                        all.extend(errs);
                    }
                }
                if unknown {
                    return ok(vec![VError::unknown(format!("Cannot determine anyOf for {}", repr()))]);
                }
                all.extend(other);
                ok(vec![VError { context: all, ..VError::new(format!("{} is not valid under any of the given schemas", repr())) }])
            }
            "const" => {
                if equal(&inst.py(), &py_json(v)) { none() } else { msg(format!("{} was expected", jrepr(v))) }
            }
            "contains" => self.contains(v, inst, schema, ctx),
            "dependencies" | "dependentRequired" | "dependentExcluded" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                let mut out = Vec::new();
                for (prop, dep) in v.entries() {
                    let key = Py::Str(Cow::Borrowed(prop));
                    if !inst.has(&key) {
                        continue;
                    }
                    match (k, dep) {
                        ("dependentExcluded", _) => {
                            for each in dep.items() {
                                if inst.has(&py_json(each)) {
                                    let at = inst.entries().into_iter().find(|(kk, _)| py_eq(&py(kk), &py_json(each)));
                                    let e = VError::new(format!("{} should not be included with {}", jrepr(each), py_repr(prop)));
                                    out.push(match at {
                                        Some(n) => e.at(Seg::Key(n)),
                                        None => e,
                                    });
                                }
                            }
                        }
                        ("dependentRequired", _) | (_, Json::Arr(_)) => {
                            for each in dep.items() {
                                if !inst.has(&py_json(each)) {
                                    out.push(VError::new(format!("{} is a dependency of {}", jrepr(each), py_repr(prop))));
                                }
                            }
                        }
                        _ => out.extend(self.descend(inst, dep, ctx, None, Some(prop.clone()), None)),
                    }
                }
                ok(out)
            }
            "enum" | "enumCaseInsensitive" => {
                let items = v.items();
                let p = inst.py();
                let (p, lowered): (Py, Vec<Py>) = if k == "enumCaseInsensitive" {
                    let low = |x: Py<'t>| match x {
                        Py::Str(s) => Py::Str(Cow::Owned(s.to_lowercase())),
                        o => o,
                    };
                    (low(p), items.iter().map(|j| low(py_json(j).into_static())).collect())
                } else {
                    (p, items.iter().map(|j| py_json(j).into_static()).collect())
                };
                let zero_or_one = matches!(p.number(), Some(x) if x == 0.0 || x == 1.0) && !p.is_str();
                let hit = if zero_or_one { lowered.iter().any(|e| equal_unbool(&p, e)) } else { lowered.iter().any(|e| equal(&p, e)) };
                if hit {
                    return none();
                }
                let shown = if k == "enumCaseInsensitive" { Py::List(lowered).repr() } else { jrepr(v) };
                let tail = if k == "enumCaseInsensitive" { " (case-insensitive)" } else { "" };
                msg(format!("{} is not one of {shown}{tail}", p.repr()))
            }
            "exclusiveMaximum" | "exclusiveMinimum" | "maximum" | "minimum" => {
                let t = match inst.scalar() {
                    Some(Py::Str(s)) => match py_float_parse(&s) {
                        Some(f) => f,
                        None => return none(),
                    },
                    Some(Py::Bool(_)) | None => return none(),
                    Some(p) => match p.number() {
                        Some(f) => f,
                        None => return none(),
                    },
                };
                let m = num(v);
                let (bad, words) = match k {
                    "exclusiveMaximum" => (t >= m, "greater than or equal to the maximum of"),
                    "exclusiveMinimum" => (t <= m, "less than or equal to the minimum of"),
                    "maximum" => (t > m, "greater than the maximum of"),
                    _ => (t < m, "less than the minimum of"),
                };
                if bad { msg(format!("{} is {words} {}", repr(), jrepr(v))) } else { none() }
            }
            "if" => {
                let c = Ctx { add_cfn_lint_keyword: false, ..ctx.clone() };
                let if_ctx = Ctx { unresolvable: true, ..c.clone() };
                let errs = self.iter_errors(inst, v, &if_ctx);
                if errs.iter().any(|e| e.unknown) {
                    return ok(vec![VError::unknown(format!("Cannot determine if condition for {}", repr()))]);
                }
                let branch = if errs.is_empty() { "then" } else { "else" };
                match schema.get(branch) {
                    Some(s) => ok(self.descend(inst, s, &c, None, Some(branch.into()), None)),
                    None => none(),
                }
            }
            "items" => {
                if !Self::is_type(&inst, "array") {
                    return none();
                }
                let items = inst.items();
                // `len(schema.get("prefixItems", []))`: a user schema's odd value raises
                let prefix = match schema.get("prefixItems") {
                    None | Some(Json::Arr(_)) => schema.get("prefixItems").map_or(0, |p| p.items().len()),
                    Some(Json::Str(s)) => s.chars().count(),
                    Some(Json::Obj(o)) => o.len(),
                    Some(p) => return (Vec::new(), Some(Raised(format!("object of type '{}' has no len()", crate::rules_r16::py_type(p))))),
                };
                if items.len() <= prefix {
                    return none();
                }
                let extra = items.len() - prefix;
                if *v == Json::Bool(false) {
                    let rest = if extra != 1 { Py::List(items[prefix..].iter().map(|n| py(n)).collect()).repr() } else { py(items[prefix]).repr() };
                    let word = if prefix != 1 { "items" } else { "item" };
                    return msg(format!("Expected at most {prefix} {word} but found {extra} extra: {rest}"));
                }
                ok((prefix..items.len()).flat_map(|i| self.descend(inst.child(items[i]), v, ctx, Some(Seg::Index(i)), None, Some("*"))).collect())
            }
            "prefixItems" => {
                if !Self::is_type(&inst, "array") {
                    return none();
                }
                let items = inst.items();
                // `zip(enumerate(instance), prefixItems)` then `descend`: a non-iterable raises, a non-schema item too
                let subs: Vec<Json> = match v {
                    Json::Arr(a) => a.clone(),
                    Json::Str(t) => t.chars().map(|c| Json::Str(c.to_string())).collect(),
                    Json::Obj(o) => o.iter().map(|(k, _)| Json::Str(k.clone())).collect(),
                    _ => return (Vec::new(), Some(Raised(format!("'{}' object is not iterable", crate::rules_r16::py_type(v))))),
                };
                let mut out = Vec::new();
                for (i, (n, s)) in items.iter().zip(&subs).enumerate() {
                    if !matches!(s, Json::Obj(_) | Json::Bool(_)) {
                        return (out, Some(Raised(format!("'{}' object has no attribute 'get'", crate::rules_r16::py_type(s)))));
                    }
                    out.extend(self.descend(inst.child(n), s, ctx, Some(Seg::Index(i)), Some(i.to_string()), Some("*")));
                }
                ok(out)
            }
            "maxItems" | "minItems" => match count_arr() {
                Some(n) if (k == "maxItems" && n as f64 > num(v)) || (k == "minItems" && (n as f64) < num(v)) => {
                    msg(format!("expected {} item count: {}, found: {n}", if k == "maxItems" { "maximum" } else { "minimum" }, jrepr(v)))
                }
                _ => none(),
            },
            "maxProperties" | "minProperties" => match count_obj() {
                Some(n) if (k == "maxProperties" && n as f64 > num(v)) || (k == "minProperties" && (n as f64) < num(v)) => {
                    msg(format!("expected {} property count: {}, found: {n}", if k == "maxProperties" { "maximum" } else { "minimum" }, jrepr(v)))
                }
                _ => none(),
            },
            "maxLength" | "minLength" => match inst.as_str().map(|s| s.chars().count()) {
                Some(n) if (k == "maxLength" && n as f64 > num(v)) || (k == "minLength" && (n as f64) < num(v)) => {
                    msg(format!("expected {} length: {}, found: {n}", if k == "maxLength" { "maximum" } else { "minimum" }, jrepr(v)))
                }
                _ => none(),
            },
            "maxUniqueItems" => {
                let Some(_) = count_arr() else { return none() };
                let mut seen: Vec<String> = Vec::new();
                for n in inst.items() {
                    let key = match py(n) {
                        Py::Bool(b) => format!("\0{b}"),
                        p => p.str(),
                    };
                    if !seen.contains(&key) {
                        seen.push(key);
                    }
                }
                if seen.len() as f64 > num(v) { msg(format!("expected maximum unique item count: {}, found: {}", jrepr(v), seen.len())) } else { none() }
            }
            "multipleOf" => {
                let t = match inst.scalar() {
                    Some(Py::Str(s)) => match py_float_parse(&s) {
                        Some(f) => f,
                        None => return none(),
                    },
                    Some(Py::Bool(_)) | None => return none(),
                    Some(p) => match p.number() {
                        Some(f) => f,
                        None => return none(),
                    },
                };
                let failed = match v {
                    Json::Float(d) => {
                        let q = t / d;
                        q.is_finite() && q.trunc() != q
                    }
                    _ => {
                        let d = num(v);
                        // Python's `%` is truthy when not zero, and NaN is truthy
                        t - d * (t / d).floor() != 0.0
                    }
                };
                let shown = match v {
                    Json::Float(f) => py_float(*f),
                    other => jrepr(other),
                };
                if failed { msg(format!("{} is not a multiple of {shown}", repr())) } else { none() }
            }
            "not" => {
                let c = Ctx { add_cfn_lint_keyword: false, unresolvable: true, ..ctx.clone() };
                let errs = self.iter_errors(inst, v, &c);
                if errs.iter().any(|e| e.unknown) {
                    return ok(vec![VError::unknown(format!("Cannot determine not for {}", repr()))]);
                }
                if errs.is_empty() { msg(format!("{} should not be valid under {}", repr(), jrepr(v))) } else { none() }
            }
            "oneOf" => {
                let c = Ctx { add_cfn_lint_keyword: false, unresolvable: true, ..ctx.clone() };
                let (mut all, mut valid, mut unknown) = (Vec::new(), Vec::new(), false);
                for (i, s) in v.items().iter().enumerate() {
                    let errs = self.descend(inst, s, &c, None, Some(i.to_string()), None);
                    if errs.iter().any(|e| e.unknown) {
                        unknown = true;
                    } else if errs.is_empty() {
                        valid.push(s);
                    } else {
                        all.extend(errs);
                    }
                }
                if unknown && valid.len() < 2 {
                    return ok(vec![VError::unknown(format!("Cannot determine oneOf for {}", repr()))]);
                }
                match valid.len() {
                    1 => none(),
                    0 => ok(vec![VError { context: all, ..VError::new(format!("{} is not valid under any of the given schemas", repr())) }]),
                    _ => msg(format!("{} is valid under each of {}", repr(), valid.iter().map(|s| jrepr(s)).collect::<Vec<_>>().join(", "))),
                }
            }
            "pattern" => {
                let text = match inst.scalar() {
                    Some(Py::Str(s)) => s.to_string(),
                    Some(Py::Bool(b)) => b.to_string(),
                    Some(Py::Int(i)) => i.to_string(),
                    Some(Py::BigInt(s)) => s,
                    Some(Py::Float(f)) if f.is_nan() => "NaN".into(),
                    Some(Py::Float(f)) if f.is_infinite() => if f > 0.0 { "Infinity" } else { "-Infinity" }.into(),
                    Some(Py::Float(f)) => py_float(f),
                    _ => return none(),
                };
                let Some(p) = v.as_str() else { return none() };
                match Regex::new(p) {
                    // A pattern this engine cannot read is not reported: silence over a guess.
                    Err(_) => none(),
                    Ok(re) if re.search(&text) => none(),
                    // E3031 `exceptions` (configure_rules): `re.match(exception, instance)` on a resource property
                    Ok(_) if ctx.cfn_path.first().is_some_and(|c| &**c == "Resources") && crate::providers::rule_values("E3031", "exceptions").iter().any(|e| Regex::new(&format!("\\A(?:{e})")).is_ok_and(|r| r.search(&text))) => none(),
                    Ok(_) => msg(format!("{} does not match {}", py_repr(&text), py_repr(p))),
                }
            }
            "patternProperties" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                let mut out = Vec::new();
                for (pattern, sub) in v.entries() {
                    let Ok(re) = Regex::new(pattern) else { continue };
                    for entry in inst.entries() {
                        if let Py::Str(s) = py(&entry.0)
                            && re.search(&s)
                        {
                            let c = if ctx.swaps & (SWAP_RESOURCES | SWAP_PATTERN_LINT) != 0 { &Ctx { add_cfn_lint_keyword: true, ..ctx.clone() } } else { ctx };
                            out.extend(self.descend(inst.child(&entry.1), sub, c, Some(Seg::Key(entry)), Some(pattern.clone()), Some("*")));
                        }
                    }
                }
                ok(out)
            }
            "properties" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                let mut out = Vec::new();
                for (p, sub) in v.entries() {
                    let key = Py::Str(Cow::Borrowed(p));
                    if let Some(entry) = inst.entries().into_iter().rev().find(|(kk, _)| py_eq(&py(kk), &key)) {
                        out.extend(self.descend(inst.child(&entry.1), sub, ctx, Some(Seg::Key(entry)), Some(p.clone()), Some(p)));
                    }
                }
                ok(out)
            }
            "propertyNames" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                if !matches!(v, Json::Obj(_) | Json::Bool(_)) && !inst.entries().is_empty() {
                    return (Vec::new(), Some(Raised(format!("'{}' object has no attribute 'get'", crate::rules_r16::py_type(v)))));
                }
                ok(inst.entries().into_iter().flat_map(|entry| self.descend(Inst::of(&entry.0), v, ctx, Some(Seg::Key(entry)), None, None)).collect())
            }
            "required" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                ok(v.items().iter().filter(|p| !inst.has(&py_json(p))).map(|p| VError::new(format!("{} is a required property", jrepr(p)))).collect())
            }
            "requiredOr" | "requiredXor" => {
                if !Self::is_type(&inst, "object") {
                    return none();
                }
                let hits: Vec<&(Node, Node)> = inst.entries().into_iter().filter(|(kk, _)| v.items().iter().any(|r| py_eq(&py(kk), &py_json(r)))).collect();
                let word = if k == "requiredOr" { "One" } else { "Only one" };
                let text = format!("{word} of {} is a required property", jrepr(v));
                if hits.is_empty() {
                    return msg(text);
                }
                if k == "requiredXor" && hits.len() > 1 {
                    // `set(required).intersection(instance.keys())` adds the hits in key order; errors follow that set
                    let keys: Vec<Option<String>> = hits.iter().map(|h| match py(&h.0) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect();
                    let order = crate::pyhash::set_order(&keys).filter(|o| o.len() == hits.len()).unwrap_or_else(|| (0..hits.len()).collect());
                    return ok(order.into_iter().map(|i| VError::new(text.clone()).at(Seg::Key(hits[i]))).collect());
                }
                none()
            }
            "type" => {
                let types = ensure_list(v);
                let fits = |t: &Json| t.as_str().is_some_and(|t| if ctx.strict_types { Self::is_type(&inst, t) } else { Self::raw_type(&inst, t) });
                if types.iter().any(|t| fits(t)) {
                    return none();
                }
                msg(format!("{} is not of type {}", repr(), types.iter().map(|t| jrepr(t)).collect::<Vec<_>>().join(", ")))
            }
            "uniqueItems" => {
                if !v.truthy() || !Self::is_type(&inst, "array") || uniq(&inst.items()) {
                    return none();
                }
                msg("array items are not unique".into())
            }
            "uniqueKeys" => {
                if !v.truthy() || !Self::is_type(&inst, "array") {
                    return none();
                }
                let keys: Vec<Py> = v.items().iter().map(py_json).collect();
                let mut seen: Vec<Vec<Py>> = Vec::new();
                for item in inst.items() {
                    let Kind::Map(m) = &item.kind else { continue };
                    let picked: Option<Vec<Py>> = keys.iter().map(|key| m.iter().rev().find(|(kk, _)| py_eq(&py(kk), key)).map(|(_, vv)| py(vv))).collect();
                    let Some(picked) = picked else { continue };
                    if ctx.swaps & SWAP_NAMED_SIDS != 0 && keys.iter().zip(&picked).any(|(k, p)| matches!((k, p), (Py::Str(k), Py::Str(p)) if k == "Sid" && p.is_empty())) {
                        continue;
                    }
                    if seen.iter().any(|s| s.iter().zip(&picked).all(|(a, b)| equal(a, b))) {
                        return msg(format!("array items are not unique for keys {}", jrepr(v)));
                    }
                    seen.push(picked);
                }
                none()
            }
            SCENARIOS => ok(vec![VError::unknown("Fn::If scenarios are not built")]),
            // E3710 `Lifecycle.lifecycle` and E3024 `Tagging.tagging` on a provider schema (src/rules_res2.rs)
            "lifecycle" => ok(crate::rules_res2::lifecycle(v, schema.get("typeName").and_then(Json::as_str))),
            "tagging" => ok(crate::rules_res2::tagging(self, v, inst, ctx)),
            "cfnLint" => {
                let c = Ctx { add_cfn_lint_keyword: false, ..ctx.clone() };
                // `for keyword in keywords`: a list's items, or (left as written next to `$ref`) a string's characters,
                // a mapping's keys; E3040 is registered for `*` (only a user schema writes it)
                let kws: Vec<Cow<str>> = match v {
                    Json::Arr(a) => a.iter().filter_map(Json::as_str).map(Cow::Borrowed).collect(),
                    Json::Str(s) => s.chars().map(|ch| Cow::Owned(ch.to_string())).collect(),
                    Json::Obj(o) => o.iter().map(|(k, _)| Cow::Borrowed(k.as_str())).collect(),
                    _ => return (Vec::new(), Some(Raised(format!("'{}' object is not iterable", crate::rules_r16::py_type(v))))),
                };
                ok(kws.iter().flat_map(|kw| if kw == "*" { crate::rules_r16::e3040(self.root, inst, &c) } else { self.hooks.cfn_lint(kw, inst, &c) }).collect())
            }
            // E1028 `If.fn_if`: a well-formed `Fn::If` checks both values against the schema
            "fn_if" => self.fn_if(v, inst, ctx),
            // E1020 `Ref.ref` (src/fn_schema.rs)
            // a `Ref` whose value is a function: that function against `ref.json`, its errors named after `Ref`
            "ref" if !ctx.unresolvable && crate::fn_schema::holds_function(inst) => ok(crate::fn_schema::ref_fn(self.hooks, inst, ctx)),
            "ref" if !ctx.unresolvable => {
                let mut out = crate::rules_fnval::fn_ref(self, v, inst, ctx, self.hooks.fn_ref(&self.resolve_type(v, 0), inst));
                out.extend(crate::fn_schema::ref_no_echo(&self.resolve_type(v, 0), inst, ctx));
                out.extend(crate::rules_keyword::ref_child(inst, ctx));
                out.extend(crate::fn_schema::ref_format(v, &self.resolve_type(v, 0), inst, ctx));
                ok(out)
            }
            // `cfnContext` and `dynamicValidation` (`_keywords_cfn.py`), as the function schemas use them
            "cfnContext" => ok(self.cfn_context(v, inst, ctx)),
            "dynamicValidation" => ok(crate::fn_schema::dynamic_validation(self, v, inst, ctx)),
            "cfnGather" => ok(crate::gather::cfn_gather(self, v, inst, ctx)),
            "cfnUnresolved" => ok(vec![VError::unknown("Cannot resolve gathered schema value")]),
            // `BaseFn.validate` of the functions whose rule adds nothing to it that reaches E1020 (src/fn_schema.rs)
            // W1020 after `BaseFn.validate` of `Fn::Sub` (src/rules_fnval.rs)
            "fn_sub" if !ctx.unresolvable => ok(crate::rules_fnval::fn_sub(self, v, inst, ctx, crate::fn_schema::base_fn(self.hooks, k, &self.resolve_type(v, 0), inst, ctx))),
            "fn_base64" | "fn_cidr" | "fn_findinmap" | "fn_getazs" | "fn_importvalue" | "fn_join" | "fn_select" | "fn_split" | "fn_sub" if !ctx.unresolvable => ok(crate::rules_fnval::fn_value(self, v, k, inst, ctx, crate::fn_schema::base_fn(self.hooks, k, &self.resolve_type(v, 0), inst, ctx))),
            "dynamicReferenceSpaces" | "rawPseudoParameter" => ok(crate::rules_fnval::raw_string(k, inst)),
            // E1050 and its children E1027, E1051, W1051 (src/rules_fnval.rs)
            "dynamicReference" => ok(inst.as_str().map(|s| crate::rules_fnval::dynamic_reference(s, ctx)).unwrap_or_default()),
            // E1010 `GetAtt.fn_getatt` (src/fn_schema.rs)
            "fn_getatt" if !ctx.unresolvable => ok(crate::fn_schema::fn_getatt(self.hooks, v, &self.resolve_type(v, 0), v.get("type").is_some(), inst, ctx)),
            // E1031 `ToJsonString.fn_tojsonstring` asks for the transform before anything else (src/transform.rs)
            "fn_tojsonstring" if !crate::fn_schema::lang_ext() => ok(crate::transform::fn_tojsonstring()),
            // W1040: the JSON text of a literal object or list against the property's schema
            // (what the argument's `cfnContext` cannot tell concerns an argument that is itself a function: no value then)
            "fn_tojsonstring" if !ctx.unresolvable => {
                let base = crate::fn_schema::base_fn(self.hooks, k, &self.resolve_type(v, 0), inst, ctx).into_iter().filter(|e| !e.unknown).collect();
                ok(crate::rules_fnval::fn_value(self, v, k, inst, ctx, base))
            }
            "fn_length" if !crate::fn_schema::lang_ext() => ok(crate::fn_schema::transform_error("Fn::Length").into_iter().collect()),
            // with the transform: `length.json` asks for a list or one of five functions (Linux lot 3028 lo/004604)
            "fn_length" if !ctx.unresolvable => {
                let Some(entry) = inst.node.entries().first() else { return none() };
                let fine = match py(&entry.1) {
                    Py::None | Py::List(_) => true,
                    Py::Str(s) if dyn_ref().0.search(&s) => true,
                    Py::Dict(_) => is_function(&Inst::of(&entry.1)).is_some_and(|(f, _)| ["Ref", "Fn::FindInMap", "Fn::Split", "Fn::If", "Fn::GetAZs"].contains(&f)),
                    _ => false,
                };
                if fine {
                    return none();
                }
                let mut e = VError::new(format!("{} is not of type 'array'", py(&entry.1).repr()));
                e.rule = Some("E1030");
                e.path.push_back(Seg::Key(entry));
                ok(vec![e])
            }
            // E1033 `GetStackOutput.fn_getstackoutput`: `BaseFn.validate` (src/fn_schema.rs)
            "fn_getstackoutput" if !ctx.unresolvable => ok(crate::fn_schema::base_fn(self.hooks, k, &self.resolve_type(v, 0), inst, ctx)),
            // CloudFormation functions: in composite validation (anyOf, oneOf, if, not) they cannot be resolved.
            "ref" | "fn_base64" | "fn_cidr" | "fn_findinmap" | "fn_getatt" | "fn_getazs" | "fn_importvalue" | "fn_join" | "fn_select" | "fn_split"
            | "fn_sub" | "fn_transform" | "fn_tojsonstring" | "fn_length" | "fn_getstackoutput" => {
                if ctx.unresolvable {
                    // the format rules still run there: E1040 replaces the unknown error, E1041 follows it
                    let mut out = match k {
                        "fn_getatt" => crate::fn_schema::getatt_unresolvable(v, inst),
                        "ref" => crate::fn_schema::ref_format(v, &self.resolve_type(v, 0), inst, ctx),
                        _ => Vec::new(),
                    };
                    if k != "fn_getatt" || out.is_empty() {
                        out.push(VError::unknown("Cannot resolve function in composite validation"));
                    }
                    ok(out)
                } else {
                    none()
                }
            }
            // E1103 `Format.format` (src/formats.rs): only a Python `str` is checked
            "format" => {
                let (Some(Py::Str(s)), Some(f)) = (inst.scalar(), v.as_str()) else { return none() };
                match crate::formats::check(f, &s, &ctx.cfn_path.join("/")) {
                    crate::formats::Verdict::Valid => none(),
                    crate::formats::Verdict::Unknown => ok(vec![VError::unknown(format!("Cannot check format {f}"))]),
                    crate::formats::Verdict::Invalid(m, rule) => ok(vec![VError { rule, ..VError::new(m) }]),
                }
            }
            // Owned by other rules (dynamic references, pseudo parameters) or not ported yet
            // (cfnContext, cfnGather, dynamicValidation): nothing is reported here.
            _ => none(),
        }
    }

    /// `If.fn_if`. Its structure (`other/functions/if.json`: three items, the first a condition name of the
    /// template) failing is reported by E1028 alone and stops it; that case answers "unknown" here, since only the
    /// values are checked by this engine. The condition scenarios only decide W1028, so both values are checked.
    fn fn_if<'t>(&self, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> (Errors<'t>, Option<Raised>) {
        let unknown = || (crate::fn_schema::fn_if_structure(self.hooks, inst, ctx), None);
        let Some(entry) = inst.node.entries().first() else { return unknown() };
        // a null value passes `if.json` (cfn-lint skips None), then `value[0]` raises (Linux lot 3022 lo/007095)
        if matches!(py(&entry.1), Py::None) && crate::fn_schema::base_fn(self.hooks, "fn_if", &[], inst, ctx).is_empty() {
            return (Vec::new(), Some(Raised(String::from("'NoneType' object is not subscriptable"))));
        }
        let Kind::Seq(items) = &entry.1.kind else { return unknown() };
        let name = match items.first().map(py) {
            Some(Py::Str(n)) if items.len() == 3 => n.to_string(),
            _ => return unknown(),
        };
        if !self.hooks.conditions().is_some_and(|names| names.contains(&name)) {
            return unknown();
        }
        let mut c = ctx.clone();
        c.path.push(Seg::Key(entry));
        let mut out = Vec::new();
        for (i, item) in items.iter().enumerate().skip(1) {
            // cfn-lint 1.63: a branch that can never be chosen is reported (W1028) and not validated further
            if let Some(e) = crate::rules_fnval::if_unreachable(&name, i, entry, ctx) {
                if crate::rules_fnval::reported("W1028") {
                    out.push(e);
                }
                continue;
            }
            for mut e in self.descend(inst.child(item), s, &c, Some(Seg::Index(i)), None, None) {
                e.path.push_front(Seg::Key(entry));
                out.push(e);
            }
        }
        (out, None)
    }

    /// `cfnContext`: `functions` (a list, or `{"$ref": ...}` to one; any other object means none) replaces the allowed
    /// functions, then `schema` is validated. `pseudoParameters`/`references` narrow `context.refs`: not ported, so
    /// such a context answers "unknown".
    fn cfn_context<'t>(&self, s: &Json, inst: Inst<'t>, ctx: &Ctx<'t>) -> Errors<'t> {
        if s.get("pseudoParameters").is_some() || s.get("references").is_some() {
            return vec![VError::unknown("cfnContext refs are not ported")];
        }
        let mut c = ctx.clone();
        if let Some(f) = s.get("functions") {
            let list = match f {
                Json::Obj(_) => f.get("$ref").and_then(Json::as_str).and_then(|r| self.resolve(r)),
                other => Some(other),
            };
            c.functions = list.map(|l| ensure_list(l).into_iter().filter_map(Json::as_str).filter_map(crate::fn_schema::function_name).collect()).unwrap_or_default();
        }
        let empty = Json::Obj(Vec::new());
        self.descend(inst, s.get("schema").unwrap_or(&empty), &c, None, Some("schema".into()), None)
    }

    /// `BaseFn.resolve_type`: the schema's `type` as a list, following `$ref`.
    fn resolve_type(&self, s: &Json, depth: u8) -> Vec<String> {
        if let Some(t) = s.get("type") {
            return ensure_list(t).into_iter().filter_map(Json::as_str).map(str::to_string).collect();
        }
        match s.get("$ref").and_then(Json::as_str).and_then(|r| self.resolve(r)) {
            Some(x) if depth < 32 => self.resolve_type(x, depth + 1),
            _ => Vec::new(),
        }
    }

    fn resolve(&self, r: &str) -> Option<&'s Json> {
        let pointer = r.strip_prefix('#')?;
        let mut at = self.root;
        for part in pointer.split('/').filter(|p| !p.is_empty()) {
            let part = part.replace("~1", "/").replace("~0", "~");
            at = match at {
                Json::Obj(_) => at.get(&part)?,
                Json::Arr(a) => a.get(part.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(at)
    }

    fn additional_properties<'t>(&self, ap: &Json, inst: Inst<'t>, schema: &Sch, ctx: &Ctx<'t>) -> (Errors<'t>, Option<Raised>) {
        if is_function(&inst).is_some_and(|(name, _)| ctx.functions.contains(&name)) || !Self::is_type(&inst, "object") {
            return (Vec::new(), None);
        }
        let props = schema.get("properties");
        let patterns: Vec<&str> = schema.get("patternProperties").map(|p| p.entries().iter().map(|(k, _)| k.as_str()).collect()).unwrap_or_default();
        let joined = Regex::new(&patterns.join("|")).ok();
        let mut extras: Vec<&'t (Node, Node)> = Vec::new();
        for entry in inst.entries() {
            let kp = py(&entry.0);
            if matches!(&kp, Py::Str(s) if s == "Fn::Transform") && ctx.functions.contains(&"Fn::Transform") {
                continue;
            }
            // `_ap_exception_fns`: `re.fullmatch("Fn::ForEach::[a-zA-Z0-9]+", key)` when ForEach is among the functions
            if let Py::Str(s) = &kp
                && ctx.functions.contains(&"Fn::ForEach::[a-zA-Z0-9]+")
                && s.strip_prefix("Fn::ForEach::").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                continue;
            }
            if props.is_some_and(|p| p.entries().iter().any(|(name, _)| py_eq(&kp, &Py::Str(Cow::Borrowed(name))))) {
                continue;
            }
            if let Py::Str(s) = &kp
                && !patterns.is_empty()
                && joined.as_ref().is_none_or(|re| re.search(s))
            {
                continue;
            }
            extras.push(entry);
        }
        // `extras = set(find_additional_properties(...))`: errors follow the set's order (string hashes under
        // PYTHONHASHSEED; ties on one line, as in a one-line JSON template, print in that order: 09/12 trial)
        let keys: Vec<Option<String>> = extras.iter().map(|e| match py(&e.0) { Py::Str(s) => Some(s.into_owned()), _ => None }).collect();
        if let Some(order) = crate::pyhash::set_order(&keys).filter(|o| o.len() == extras.len()) {
            extras = order.into_iter().map(|i| extras[i]).collect();
        }
        let mut out = Vec::new();
        if matches!(ap, Json::Obj(_)) {
            for entry in &extras {
                // E6001/E1700 `_additional_properties`: the `cfnLint` keyword back on below (cfn-rs, nhánh 46)
                let c = if ctx.swaps & SWAP_PATTERN_LINT != 0 { &Ctx { add_cfn_lint_keyword: true, ..ctx.clone() } } else { ctx };
                out.extend(self.descend(inst.child(&entry.1), ap, c, Some(Seg::Key(entry)), None, Some("*")));
            }
        } else if !ap.truthy() && !extras.is_empty() {
            if !patterns.is_empty() {
                let mut sorted = patterns.clone();
                sort_by(&mut sorted, |a, b| a < b);
                let shown = sorted.iter().map(|p| py_repr(p)).collect::<Vec<_>>().join(", ");
                for entry in &extras {
                    out.push(VError::new(format!("{} does not match any of the regexes: {shown}", py(&entry.0).repr())).at(Seg::Key(entry)));
                }
            } else {
                let names: Vec<&str> = props.map(|p| p.entries().iter().map(|(k, _)| k.as_str()).collect()).unwrap_or_default();
                // difflib calls len() on a key that is not a string: Python raises and the keyword stops. Which extras
                // come before it depends on set order (string hashes are random per process); non-string keys hash
                // to the first slots, so cfn-lint most often reports the exception alone, as here, raised by the
                // non-string key that CPython's set puts first (hash & mask).
                let mut size = 8u64;
                for n in 1..=extras.len() as u64 {
                    if n * 5 >= (size - 1) * 3 {
                        size = (n * 4 + 1).next_power_of_two().max(8);
                    }
                }
                let slot = |p: &Py| match p {
                    Py::Bool(b) => u64::from(*b),
                    Py::Int(i) => (if *i == -1 { -2 } else { *i }) as u64 & (size - 1),
                    Py::Float(f) if f.fract() == 0.0 && f.abs() < 1e18 => (*f as i64) as u64 & (size - 1),
                    _ => size,
                };
                let odd = extras.iter().map(|e| py(&e.0)).filter(|k| !k.is_str()).enumerate().min_by_key(|(i, k)| (slot(k), *i)).map(|(_, k)| k);
                if !names.is_empty()
                    && let Some(odd) = odd
                {
                    return (Vec::new(), Some(Raised(format!("object of type '{}' has no len()", odd.type_name()))));
                }
                for entry in &extras {
                    let kp = py(&entry.0);
                    let Py::Str(s) = &kp else {
                        out.push(VError::new(format!("Additional properties are not allowed ({} was unexpected)", kp.repr())).at(Seg::Key(entry)));
                        continue;
                    };
                    let text = match names.iter().find(|n| ratio(s, n) > 0.8) {
                        Some(n) => format!("Additional properties are not allowed ({} was unexpected. Did you mean {}?)", kp.repr(), py_repr(n)),
                        None => format!("Additional properties are not allowed ({} was unexpected)", kp.repr()),
                    };
                    out.push(VError::new(text).at(Seg::Key(entry)));
                }
            }
        }
        // Fn::Transform may sit beside other keys (`_ap_exception_fns`)
        if ctx.functions.contains(&"Fn::Transform") {
            out.retain(|e| !e.path.front().is_some_and(|p| p.is("Fn::Transform")));
        }
        (out, None)
    }

    fn contains<'t>(&self, sub: &Json, inst: Inst<'t>, schema: &Sch, ctx: &Ctx<'t>) -> (Errors<'t>, Option<Raised>) {
        if !Self::is_type(&inst, "array") {
            return (Vec::new(), None);
        }
        let items = inst.items();
        let min = schema.get("minContains").and_then(Json::num).unwrap_or(1.0);
        let max = schema.get("maxContains").and_then(Json::num).unwrap_or(items.len() as f64);
        let (mut matches, mut unknown) = (0usize, 0usize);
        for n in &items {
            let errs = self.iter_errors(inst.child(n), sub, ctx);
            if errs.iter().all(|e| e.unknown) {
                if errs.is_empty() {
                    matches += 1;
                    if matches as f64 > max {
                        let mut e = VError::new(format!("Too many items match the given schema (expected at most {})", py_json(schema.get("maxContains").unwrap_or(&Json::Int(items.len() as i64))).repr()));
                        e.keyword = Some("maxContains".into());
                        return (vec![e], None);
                    }
                } else {
                    unknown += 1;
                }
            }
        }
        let min_repr = py_json(schema.get("minContains").unwrap_or(&Json::Int(1))).repr();
        if unknown > 0 && (matches as f64) < min {
            return (vec![VError::unknown("Cannot determine if contains constraint is satisfied")], None);
        }
        if (matches as f64) < min {
            if matches == 0 {
                return (vec![VError::new(format!("{} does not contain items matching the given schema", inst.py().repr()))], None);
            }
            let mut e = VError::new(format!("Too few items match the given schema (expected at least {min_repr} but only {matches} matched)"));
            e.keyword = Some("minContains".into());
            return (vec![e], None);
        }
        (Vec::new(), None)
    }
}

impl Py<'_> {
    fn into_static(self) -> Py<'static> {
        match self {
            Py::None => Py::None,
            Py::Bool(b) => Py::Bool(b),
            Py::Int(i) => Py::Int(i),
            Py::BigInt(s) => Py::BigInt(s),
            Py::Float(f) => Py::Float(f),
            Py::Str(s) => Py::Str(Cow::Owned(s.into_owned())),
            Py::Date(y, m, d) => Py::Date(y, m, d),
            Py::DateTime(t) => Py::DateTime(t),
            Py::List(l) => Py::List(l.into_iter().map(Py::into_static).collect()),
            Py::Dict(d) => Py::Dict(d.into_iter().map(|(k, v)| (k.into_static(), v.into_static())).collect()),
        }
    }
}

/// A stable insertion sort: the lists sorted here are short, and this keeps std's sort machinery out of the binary.
fn sort_by<T>(v: &mut [T], mut less: impl FnMut(&T, &T) -> bool) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && less(&v[j], &v[j - 1]) {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// Python's `<` for the values `uniq` sorts; `None` where Python raises TypeError.
fn py_lt(a: &Py, b: &Py) -> Option<bool> {
    match (a, b) {
        (Py::Str(x), Py::Str(y)) => Some(x < y),
        (Py::List(x), Py::List(y)) => {
            for (p, q) in x.iter().zip(y) {
                if !py_eq(p, q) {
                    return py_lt(p, q);
                }
            }
            Some(x.len() < y.len())
        }
        (Py::Date(y, m, d), Py::Date(y2, m2, d2)) => Some((y, m, d) < (y2, m2, d2)),
        _ => match (a.number(), b.number()) {
            (Some(x), Some(y)) if !matches!(a, Py::Bool(_)) && !matches!(b, Py::Bool(_)) => Some(x < y),
            _ => None,
        },
    }
}

/// cfn-lint's `_utils.uniq`: sort when Python can, compare neighbours; otherwise compare every pair.
fn uniq(items: &[&Node]) -> bool {
    let c: Vec<Py> = items
        .iter()
        .map(|n| match py(n) {
            p @ (Py::Int(_) | Py::BigInt(_) | Py::Float(_)) => Py::Str(Cow::Owned(p.str())),
            p => p,
        })
        .collect();
    // True and False become private objects that cannot be ordered: Python falls back to pairwise comparison.
    let comparable = |a: &Py, b: &Py| py_lt(a, b).is_some() && py_lt(b, a).is_some();
    let sortable = c.len() < 2 || (!c.iter().any(|p| matches!(p, Py::Bool(_))) && c.iter().enumerate().all(|(i, a)| c[i + 1..].iter().all(|b| comparable(a, b))));
    if sortable {
        let mut order: Vec<usize> = (0..c.len()).collect();
        sort_by(&mut order, |&i, &j| py_lt(&c[i], &c[j]) == Some(true));
        return order.windows(2).all(|w| !equal(&c[w[0]], &c[w[1]]));
    }
    for (i, e) in c.iter().enumerate() {
        if c[..i].iter().any(|s| equal_unbool(s, e)) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------------------------------------------------
// From an error path to a position
// ---------------------------------------------------------------------------------------------------------------------

/// cfn-lint's `Template.get_location_yaml`: where a path points, falling back to the nearest key that has a position.
pub fn location(text: &Node, path: &[Seg]) -> Option<(crate::load::Pos, crate::load::Pos)> {
    let key_matches = |k: &Node, seg: &Seg| py_eq(&py(k), &seg.py());
    let Some((first, rest)) = path.split_first() else { return Some((text.start, text.end)) };
    if !rest.is_empty() {
        let child = match (&text.kind, first) {
            (Kind::Map(m), _) => m.iter().rev().find(|(k, _)| key_matches(k, first)).map(|(_, v)| v),
            (Kind::Seq(s), Seg::Index(i)) => s.get(*i),
            _ => None,
        };
        if let Some(found) = child.and_then(|c| location(c, rest)) {
            return Some(found);
        }
        return match &text.kind {
            Kind::Map(m) => m.iter().rev().find(|(k, _)| key_matches(k, first)).and_then(key_position),
            _ => None,
        };
    }
    match (&text.kind, first) {
        (Kind::Seq(s), Seg::Index(i)) => s.get(*i).filter(|n| !matches!(n.kind, Kind::Scalar { .. }) || matches!(py(n), Py::Str(_))).filter(|n| n.start != crate::load::Pos::default()).map(|n| (n.start, n.end)),
        (Kind::Map(m), _) => m.iter().rev().find(|(k, _)| key_matches(k, first)).and_then(key_position),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_reprs() {
        assert_eq!(py_float(1.0), "1.0");
        assert_eq!(py_float(0.1), "0.1");
        assert_eq!(py_float(1e16), "1e+16");
        assert_eq!(py_float(123456789012345.6), "123456789012345.6");
        assert_eq!(py_float(1.5e-5), "1.5e-05");
        assert_eq!(py_float(0.0001), "0.0001");
        assert_eq!(scalar("2010-09-10", true).repr(), "datetime.date(2010, 9, 10)");
        assert_eq!(scalar("2010-9-10", true).repr(), "'2010-9-10'");
        assert_eq!(scalar("2001-12-14t21:59:43.10-05:00", true).repr(), "datetime.datetime(2001, 12, 14, 21, 59, 43, 100000, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=68400)))");
        assert_eq!(scalar("2001-12-14 21:59:43Z", true).repr(), "datetime.datetime(2001, 12, 14, 21, 59, 43, tzinfo=datetime.timezone.utc)");
        assert_eq!(scalar("0x1F", true).repr(), "31");
        assert_eq!(scalar("017", true).repr(), "15");
        assert_eq!(scalar("08", true).repr(), "'08'");
        assert_eq!(scalar("1:20", true).repr(), "80");
        assert_eq!(scalar("1_000", true).repr(), "1000");
        assert_eq!(scalar("1e3", true).repr(), "'1e3'");
        assert_eq!(scalar("1.5e+3", true).repr(), "1500.0");
        assert_eq!(scalar("-.inf", true).repr(), "-inf");
        assert_eq!(scalar("y", true).repr(), "'y'");
        assert_eq!(scalar("Off", true).repr(), "False");
        assert_eq!(scalar("~", true).repr(), "None");
        assert_eq!(scalar("true", false).repr(), "'true'");
        // the shortcut in `scalar`: no value that starts with anything but a digit, a sign or a dot is read as a
        // number or a date by the three parsers (every 1- to 4-character string over these characters)
        let chars: Vec<char> = "0123456789.+-_:eExXbBoOinfaINFAtTzZ /q".chars().collect();
        fn walk(w: &mut String, chars: &[char], depth: usize) {
            if !w.is_empty() && !w.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.')) {
                assert!(yaml_float(w).is_none() && yaml_int(w).is_none() && yaml_timestamp(w).is_none(), "{w}");
            }
            if depth < 4 {
                for c in chars {
                    w.push(*c);
                    walk(w, chars, depth + 1);
                    w.pop();
                }
            }
        }
        walk(&mut String::new(), &chars, 0);
    }

    #[test]
    fn difflib_ratio() {
        assert!(ratio("Parameter", "Parameters") > 0.8);
        assert!(ratio("ResourceTypes", "Resources") > 0.8);
        assert!(ratio("Errors", "Resources") <= 0.8);
        assert_eq!(ratio("abcd", "bcde"), 0.75);
        assert_eq!(ratio("", ""), 1.0);
    }

    #[test]
    fn python_equality() {
        let s = |x: &'static str| Py::Str(Cow::Borrowed(x));
        assert!(equal(&s("TRUE"), &Py::Bool(true)) && equal(&Py::Int(1), &s("1")) && !equal(&Py::Bool(true), &Py::Int(1)));
        assert!(equal(&Py::Date(2010, 9, 9), &s("2010-09-09")));
        assert!(!equal_unbool(&Py::Bool(true), &s("true")));
    }

    struct Silent;

    impl Hooks for Silent {
        fn cfn_lint<'t>(&self, _: &str, _: Inst<'t>, _: &Ctx<'t>) -> Vec<VError<'t>> {
            Vec::new()
        }
    }

    fn flat(errs: &[VError], prefix: &str, out: &mut Vec<String>) {
        for e in errs {
            let path: Vec<String> = e.path.iter().map(|p| p.py().repr()).collect();
            let keyword = e.keyword.as_deref().filter(|k| !k.is_empty()).unwrap_or("None");
            out.push(format!("{prefix}{keyword}|{}|{}|{}", path.join("/"), e.message, if e.unknown { "unknown" } else { "" }));
            flat(&e.context, &format!("{prefix}  "), out);
        }
    }

    /// Every keyword against cfn-lint 1.61.0's own engine: `tests/schema_cases.json` holds each schema, value and the
    /// errors cfn-lint's `CfnTemplateValidator` gives (keyword | path | message | unknown), sorted.
    #[test]
    fn every_keyword_matches_cfn_lint() {
        let cases = parse_json(include_str!("../tests/schema_cases.json")).unwrap();
        let mut failures = Vec::new();
        for case in cases.items() {
            let name = case.get("name").and_then(Json::as_str).unwrap();
            let schema = case.get("schema").unwrap();
            let text = format!("x: {}\n", case.get("value").and_then(Json::as_str).unwrap());
            let doc = crate::load::load(&text).unwrap().unwrap();
            let mut ctx = Ctx::template();
            ctx.strict_types = case.get("strict") == Some(&Json::Bool(true));
            let errs = Validator::new(schema, &Silent).iter_errors(Inst::of(doc.get("x").unwrap()), schema, &ctx);
            let mut got = Vec::new();
            flat(&errs, "", &mut got);
            got.sort();
            let want: Vec<String> = case.get("expected").unwrap().items().iter().map(|e| e.as_str().unwrap().to_string()).collect();
            if got != want {
                failures.push(format!("{name}:\n  got  {got:?}\n  want {want:?}"));
            }
        }
        assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.items().len(), failures.join("\n"));
    }
}
