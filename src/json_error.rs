//! What cfn-lint says about a JSON template its YAML loader refused for an escape YAML does not have (`"\d+"` in an
//! `AllowedPattern`): `decode/cfn_json.py` reads the file again and its first error is the one reported.
use crate::load::{Pos, Problem};

enum Stop {
    /// `JSONDecodeError` of cfn_json.py, one column further than the character it means.
    Cfn(String, usize),
    /// `JSONDecodeError` of Python's own `json`.
    Python(&'static str, usize),
    /// "Expecting value", and what is not ported: the YAML error stays.
    /// shortcut: duplicate keys and a missing value inside an object, until a template has one beside a bad escape.
    Yaml,
}

struct Reader {
    s: Vec<char>,
}

impl Reader {
    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }

    fn blank(&self, mut i: usize) -> usize {
        while matches!(self.at(i), Some(' ' | '\t' | '\n' | '\r')) {
            i += 1;
        }
        i
    }

    /// `py_scanstring`: `i` is past the opening quote; gives the index past the closing one.
    fn string(&self, mut i: usize) -> Result<usize, Stop> {
        let open = Stop::Cfn("Unterminated string starting at".into(), i - 1);
        loop {
            match self.at(i) {
                None => return Err(open),
                Some('"') => return Ok(i + 1),
                Some('\\') => {
                    i += 1;
                    match self.at(i) {
                        None => return Err(open),
                        Some('u') => {
                            let hex = |c: Option<char>| c.is_some_and(|c| c.is_ascii_hexdigit());
                            if !(1..=4).all(|k| hex(self.at(i + k))) {
                                return Err(Stop::Cfn("Invalid \\uXXXX escape".into(), i));
                            }
                            i += 5;
                        }
                        Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => i += 1,
                        Some(c) => return Err(Stop::Cfn(format!("Invalid \\escape: {}", crate::load::py_repr(&c.to_string())), i)),
                    }
                }
                Some(c) if u32::from(c) < 0x20 => return Err(Stop::Cfn(format!("Invalid control character {} at", crate::load::py_repr(&c.to_string())), i + 1)),
                Some(_) => i += 1,
            }
        }
    }

    fn value(&self, i: usize, depth: usize) -> Result<usize, Stop> {
        let word = |w: &str| w.chars().enumerate().all(|(k, c)| self.at(i + k) == Some(c));
        match self.at(i) {
            // Python runs out of frames well before
            _ if depth > 300 => Err(Stop::Yaml),
            Some('"') => self.string(i + 1),
            Some('{') => self.object(i + 1, depth + 1),
            Some('[') => self.array(i + 1, depth + 1),
            Some('-' | '0'..='9') if !word("-Infinity") => self.number(i),
            _ => ["null", "true", "false", "NaN", "Infinity", "-Infinity"].iter().find(|w| word(w)).map(|w| i + w.len()).ok_or(Stop::Yaml),
        }
    }

    fn number(&self, i: usize) -> Result<usize, Stop> {
        let digits = |mut k: usize| {
            while self.at(k).is_some_and(|c| c.is_ascii_digit()) {
                k += 1;
            }
            k
        };
        let first = i + usize::from(self.at(i) == Some('-'));
        let mut end = match self.at(first) {
            Some('0') => first + 1,
            Some('1'..='9') => digits(first),
            _ => return Err(Stop::Yaml),
        };
        if self.at(end) == Some('.') && digits(end + 1) > end + 1 {
            end = digits(end + 1);
        }
        if matches!(self.at(end), Some('e' | 'E')) {
            let e = end + 1 + usize::from(matches!(self.at(end + 1), Some('+' | '-')));
            if digits(e) > e {
                end = digits(e);
            }
        }
        Ok(end)
    }

    fn array(&self, i: usize, depth: usize) -> Result<usize, Stop> {
        let mut i = self.blank(i);
        if self.at(i) == Some(']') {
            return Ok(i + 1);
        }
        loop {
            i = self.blank(self.value(i, depth)?);
            match self.at(i) {
                Some(']') => return Ok(i + 1),
                Some(',') => {}
                _ => return Err(Stop::Python("Expecting ',' delimiter", i)),
            }
            let comma = i;
            i = self.blank(i + 1);
            if self.at(i) == Some(']') {
                return Err(Stop::Python("Illegal trailing comma before end of array", comma));
            }
        }
    }

    fn object(&self, i: usize, depth: usize) -> Result<usize, Stop> {
        let mut i = self.blank(i);
        if self.at(i) == Some('}') {
            return Ok(i + 1);
        }
        let mut keys: Vec<&[char]> = Vec::new();
        loop {
            if self.at(i) != Some('"') {
                return Err(Stop::Cfn("Expecting property name enclosed in double quotes".into(), i));
            }
            let end = self.string(i + 1)?;
            keys.push(&self.s[i..end]);
            i = self.blank(end);
            if self.at(i) != Some(':') {
                return Err(Stop::Cfn("Expecting ':' delimiter".into(), i));
            }
            i = self.blank(self.value(self.blank(i + 1), depth)?);
            match self.at(i) {
                Some('}') => break,
                Some(',') => i = self.blank(i + 1),
                _ => return Err(Stop::Cfn("Expecting ',' delimiter".into(), i)),
            }
        }
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) { Err(Stop::Yaml) } else { Ok(i + 1) }
    }
}

/// The error of cfn-lint's JSON reader on `text`, `None` where it leaves the YAML one.
pub fn find(text: &str) -> Option<Problem> {
    let r = Reader { s: text.replace("\r\n", "\n").chars().collect() };
    let stop = if r.at(0) == Some('\u{feff}') {
        Stop::Python("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0)
    } else {
        match r.value(r.blank(0), 0) {
            Err(stop) => stop,
            Ok(end) if r.blank(end) < r.s.len() => Stop::Python("Extra data", r.blank(end)),
            Ok(_) => return None,
        }
    };
    let (message, at, further) = match stop {
        Stop::Cfn(m, at) => (m, at, 1),
        Stop::Python(m, at) => (m.to_string(), at, 0),
        Stop::Yaml => return None,
    };
    let before = &r.s[..at.min(r.s.len())];
    let line = before.iter().filter(|c| **c == '\n').count() + 1;
    let col = before.iter().rev().take_while(|c| **c != '\n').count() + 1 + further;
    Some(Problem { start: Pos { line, col }, end: Pos { line, col: col + 1 }, message })
}
