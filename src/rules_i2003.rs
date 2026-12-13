//! I2003 (`AllowedPattern`): a parameter's `AllowedPattern` that the mrab `regex` module (cfn-lint imports it as `re`)
//! cannot compile, with that module's own error text. A validation-only port of `regex/_regex_core.py` 2026.12.6 as
//! installed with cfn-lint 1.61.0: the scanner (`Source`, with VERBOSE spaces and comments), the parser (`parse_*`),
//! the group bookkeeping of `Info`, `fix_groups` and `_check_group_features`, and the Unicode property names
//! (data/regex-props.lzma, packed by scripts/dump_regex_props.py from `_regex.get_properties()`).
//! The few spots that need tables not carried here (`\N{name}`, non-ASCII group names or verbs, a fuzzy test that is
//! not a character class) give up quietly: no finding rather than a guess.

use crate::schema::{Inst, Py, VError, Validator};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const PROVEN: [&str; 1] = ["I2003"];
pub const UNPROVEN: [&str; 0] = [];
const ID: &str = "I2003";

pub fn reported(rule: &str) -> Option<&'static str> {
    (rule == ID && (PROVEN.contains(&ID) || crate::rules::unproven())).then_some(ID)
}

/// `AllowedPattern.validate`: `f"{instance!r} could not be compiled ({str(e)})"`.
pub fn check<'t>(inst: Inst<'t>) -> Vec<VError<'t>> {
    if reported(ID).is_none() || !Validator::is_type(&inst, "string") {
        return Vec::new();
    }
    let Py::Str(s) = crate::schema::py(inst.node) else { return Vec::new() };
    match compile_error(&s) {
        Some(m) => vec![VError::new(format!("{} could not be compiled ({m})", crate::load::py_repr(&s)))],
        None => Vec::new(),
    }
}

/// `str(e)` for what `regex.compile(pattern)` raises, or `None` when it compiles (or when the answer needs a table
/// this port does not carry).
pub fn compile_error(pattern: &str) -> Option<String> {
    let s: Vec<char> = pattern.chars().collect();
    let mut global = 0;
    let (mut p, tree) = loop {
        let mut p = Parser::new(&s, global);
        if global & ALL_VERSIONS == ALL_VERSIONS {
            return Some("VERSION0 and VERSION1 flags are mutually incompatible".into());
        }
        match p.pattern() {
            Ok(t) => break (p, t),
            Err(Er::Unscoped) => global = p.global,
            Err(e) => return finish(&s, e),
        }
    };
    if !p.at_end() {
        return finish(&s, Er::At("unbalanced parenthesis".into(), p.pos));
    }
    if ![0, ASCII, LOCALE, UNICODE].contains(&(p.flags & ALL_ENCODINGS)) {
        return Some("ASCII, LOCALE and UNICODE flags are mutually incompatible".into());
    }
    let mut calls = Vec::new();
    if let Err(e) = p.fix(&tree, false, false, &mut calls) {
        return finish(&s, e);
    }
    // `_check_group_features`: the first call of each (group, reverse, fuzzy) looks its group up
    let mut seen = HashSet::new();
    for (g, rev, fuz) in calls {
        if seen.insert((g, rev, fuz)) && g != 0 && !p.defined.contains(&(g as i64)) {
            return Some(g.to_string());
        }
    }
    None
}

fn finish(s: &[char], e: Er) -> Option<String> {
    match e {
        Er::At(m, pos) => {
            let mut out = format!("{m} at position {pos}");
            if s.contains(&'\n') {
                let before = &s[..pos.min(s.len())];
                let line = before.iter().filter(|c| **c == '\n').count() + 1;
                let col = pos - before.iter().rposition(|c| *c == '\n').map_or(0, |i| i + 1) + 1;
                out = format!("{out} (line {line}, column {col})");
            }
            Some(out)
        }
        Er::Plain(m) => Some(m),
        Er::Unknown | Er::Unscoped | Er::Parse => None,
    }
}

enum Er {
    At(String, usize),
    Plain(String),
    /// Needs a table this port does not carry: stay silent.
    Unknown,
    /// `_UnscopedFlagSet`: parse again with the new global flags.
    Unscoped,
    /// `ParseError`: the caller backtracks.
    Parse,
}
type R<T> = Result<T, Er>;

fn at<T>(m: impl Into<String>, pos: usize) -> R<T> {
    Err(Er::At(m.into(), pos))
}

// RegexFlag values (only their distinctness matters here)
const ASCII: u32 = 0x80;
const BESTMATCH: u32 = 0x1000;
const ENHANCEMATCH: u32 = 0x8000;
const FULLCASE: u32 = 0x4000;
const IGNORECASE: u32 = 0x2;
const LOCALE: u32 = 0x4;
const MULTILINE: u32 = 0x8;
const POSIX: u32 = 0x10000;
const REVERSE: u32 = 0x400;
const DOTALL: u32 = 0x10;
const UNICODE: u32 = 0x20;
const VERSION0: u32 = 0x2000;
const VERSION1: u32 = 0x100;
const WORD: u32 = 0x800;
const VERBOSE: u32 = 0x40;
const ALL_VERSIONS: u32 = VERSION0 | VERSION1;
const ALL_ENCODINGS: u32 = ASCII | LOCALE | UNICODE;
const GLOBAL_FLAGS: u32 = ALL_VERSIONS | BESTMATCH | 0x200 | ENHANCEMATCH | POSIX | REVERSE;
/// `(1 << BITS_PER_CODE) - 1` with 4-byte codes.
const UNLIMITED: u128 = 0xFFFF_FFFF;

fn flag(name: &str) -> Option<u32> {
    Some(match name {
        "a" => ASCII,
        "b" => BESTMATCH,
        "e" => ENHANCEMATCH,
        "f" => FULLCASE,
        "i" => IGNORECASE,
        "L" => LOCALE,
        "m" => MULTILINE,
        "p" => POSIX,
        "r" => REVERSE,
        "s" => DOTALL,
        "u" => UNICODE,
        "V0" => VERSION0,
        "V1" => VERSION1,
        "w" => WORD,
        "x" => VERBOSE,
        _ => return None,
    })
}

/// Group names as the parser keeps them: `int(name)` works or it is looked up in `group_index`.
#[derive(Clone)]
enum G {
    Num(u128),
    Name(String),
}

/// The parsed tree, kept only as far as errors depend on it.
enum N {
    /// `Character` (`positive` for sets) and every other non-empty leaf (`ch: None`).
    Leaf { ch: Option<u32>, positive: bool },
    Seq(Vec<N>),
    Branch(Vec<N>),
    Group(i64, Box<N>),
    Repeat(Box<N>),
    Atomic(Box<N>),
    Fuzzy(Box<N>),
    Look { behind: bool, positive: bool, sub: Box<N> },
    LookCond { sub: Box<N>, yes: Box<N>, no: Box<N> },
    Cond { group: G, yes: Box<N>, no: Box<N>, pos: usize },
    Ref { group: G, pos: usize },
    Call { group: G, pos: usize },
}

impl N {
    fn other() -> N {
        N::Leaf { ch: None, positive: true }
    }
    fn chr(c: char) -> N {
        N::Leaf { ch: Some(c as u32), positive: true }
    }
    fn is_empty(&self) -> bool {
        match self {
            N::Seq(v) | N::Branch(v) => v.iter().all(N::is_empty),
            N::Repeat(s) | N::Atomic(s) | N::Fuzzy(s) => s.is_empty(),
            N::Look { positive, sub, .. } => *positive && sub.is_empty(),
            N::LookCond { sub, yes, .. } => sub.is_empty() && yes.is_empty(),
            N::Cond { yes, no, .. } => yes.is_empty() && no.is_empty(),
            _ => false,
        }
    }
}

fn py_isspace(c: char, unicode: bool) -> bool {
    if unicode {
        c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
    } else {
        matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b')
    }
}

/// Non-ASCII letters whose Python answers are certain without Unicode tables: `isalpha()`, XID_Start and XID_Continue
/// all hold, `isdigit()` does not (Latin-1 and Latin Extended-A/B letters, Vietnamese, basic Greek and Cyrillic, CJK).
fn letter(c: char) -> bool {
    matches!(c, '\u{c0}'..='\u{24f}' | '\u{1ea0}'..='\u{1ef9}' | '\u{391}'..='\u{3a1}' | '\u{3a3}'..='\u{3a9}' | '\u{3b1}'..='\u{3c9}' | '\u{410}'..='\u{44f}' | '\u{4e00}'..='\u{9fff}')
        && c != '\u{d7}'
        && c != '\u{f7}'
}

fn digits_value(d: &str) -> u128 {
    d.bytes().fold(0u128, |n, b| n.saturating_mul(10).saturating_add(u128::from(b - b'0')).min(1 << 100))
}

struct Parser<'s> {
    s: &'s [char],
    pos: usize,
    ignore_space: bool,
    unicode_space: bool,
    flags: u32,
    global: u32,
    group_count: usize,
    group_index: HashMap<String, usize>,
    group_name: HashMap<usize, String>,
    open_groups: Vec<i64>,
    open_group_count: HashMap<i64, usize>,
    branch_groups: HashSet<usize>,
    private: i64,
    defined: HashSet<i64>,
}

impl<'s> Parser<'s> {
    fn new(s: &'s [char], global: u32) -> Self {
        let version = if global & ALL_VERSIONS != 0 { global & ALL_VERSIONS } else { VERSION0 };
        let flags = global | if version == VERSION1 { FULLCASE } else { 0 };
        Parser {
            s,
            pos: 0,
            ignore_space: flags & VERBOSE != 0,
            unicode_space: flags & VERSION1 != 0,
            flags,
            global: flags,
            group_count: 0,
            group_index: HashMap::new(),
            group_name: HashMap::new(),
            open_groups: Vec::new(),
            open_group_count: HashMap::new(),
            branch_groups: HashSet::new(),
            private: 0,
            defined: HashSet::new(),
        }
    }

    fn v1(&self) -> bool {
        self.flags & ALL_VERSIONS == VERSION1
    }

    // ---- Source ----

    /// Skips spaces and `#` comments from `pos` under VERBOSE; `None` when a comment runs to the end (ValueError).
    fn skip(&self, mut pos: usize) -> Option<usize> {
        while pos < self.s.len() {
            let c = self.s[pos];
            if py_isspace(c, self.unicode_space) {
                pos += 1;
            } else if c == '#' {
                pos += self.s[pos..].iter().position(|c| *c == '\n')?;
            } else {
                break;
            }
        }
        Some(pos)
    }

    fn peek(&self) -> Option<char> {
        let pos = if self.ignore_space { self.skip(self.pos)? } else { self.pos };
        self.s.get(pos).copied()
    }

    fn get(&mut self, raw: bool) -> Option<char> {
        let mut pos = self.pos;
        if self.ignore_space && !raw {
            match self.skip(pos) {
                Some(p) => pos = p,
                None => {
                    self.pos = self.s.len();
                    return None;
                }
            }
        }
        match self.s.get(pos) {
            Some(c) => {
                self.pos = pos + 1;
                Some(*c)
            }
            None => {
                self.pos = pos;
                None
            }
        }
    }

    fn get_while(&mut self, test: impl Fn(char) -> bool, keep_spaces: bool) -> String {
        let mut out = String::new();
        if self.ignore_space && !keep_spaces {
            let mut pos = self.pos;
            loop {
                let Some(&c) = self.s.get(pos) else {
                    self.pos = self.s.len();
                    return out;
                };
                if py_isspace(c, self.unicode_space) {
                    pos += 1;
                } else if c == '#' {
                    match self.s[pos..].iter().position(|c| *c == '\n') {
                        Some(i) => pos += i,
                        None => {
                            self.pos = self.s.len();
                            return out;
                        }
                    }
                } else if test(c) {
                    out.push(c);
                    pos += 1;
                } else {
                    self.pos = pos;
                    return out;
                }
            }
        }
        while let Some(&c) = self.s.get(self.pos).filter(|c| test(**c)) {
            out.push(c);
            self.pos += 1;
        }
        out
    }

    fn matches(&mut self, sub: &str) -> bool {
        let mut pos = self.pos;
        for c in sub.chars() {
            if self.ignore_space {
                match self.skip(pos) {
                    Some(p) => pos = p,
                    None => return false,
                }
            }
            if self.s.get(pos) != Some(&c) {
                return false;
            }
            pos += 1;
        }
        self.pos = pos;
        true
    }

    fn expect(&mut self, sub: &str) -> R<()> {
        if self.matches(sub) {
            Ok(())
        } else {
            at(format!("missing {sub}"), self.pos)
        }
    }

    fn at_end(&self) -> bool {
        let pos = if self.ignore_space { self.skip(self.pos) } else { Some(self.pos) };
        pos.is_none_or(|p| p >= self.s.len())
    }

    // ---- Info ----

    fn open_group(&mut self, name: Option<&str>) -> i64 {
        let group = match name.and_then(|n| self.group_index.get(n)) {
            Some(g) => *g,
            None => {
                loop {
                    self.group_count += 1;
                    if self.branch_groups.contains(&self.group_count) {
                        continue;
                    }
                    if name.is_none() || !self.group_name.contains_key(&self.group_count) {
                        break;
                    }
                }
                if let Some(n) = name {
                    self.group_index.insert(n.to_string(), self.group_count);
                    self.group_name.insert(self.group_count, n.to_string());
                }
                self.group_count
            }
        };
        self.branch_groups.insert(group);
        let mut g = group as i64;
        if self.open_groups.contains(&g) {
            self.private += 1;
            g = -self.private;
        }
        self.open_groups.push(g);
        *self.open_group_count.entry(g).or_insert(0) += 1;
        g
    }

    fn is_open_group(&self, name: &G) -> bool {
        if self.v1() {
            return false;
        }
        let g = match name {
            G::Num(n) => Some(*n as i128),
            G::Name(s) => self.group_index.get(s).map(|g| *g as i128),
        };
        g.is_some_and(|g| self.open_groups.iter().any(|o| i128::from(*o) == g))
    }

    // ---- parser ----

    fn pattern(&mut self) -> R<N> {
        let mut branches = vec![self.sequence()?];
        while self.matches("|") {
            branches.push(self.sequence()?);
        }
        Ok(if branches.len() == 1 { branches.pop().unwrap_or(N::Seq(Vec::new())) } else { N::Branch(branches) })
    }

    /// Scoped flags (and VERBOSE) come back when a subpattern ends.
    fn scoped<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        let saved = self.flags;
        let r = f(self);
        self.flags = saved;
        self.ignore_space = self.flags & VERBOSE != 0;
        r
    }

    fn sub_then_close(&mut self) -> R<N> {
        self.scoped(|p| {
            let sub = p.pattern()?;
            p.expect(")")?;
            Ok(sub)
        })
    }

    fn sequence(&mut self) -> R<N> {
        // `None` markers: a quantifier must follow an item
        let mut seq: Vec<Option<N>> = vec![None];
        loop {
            let saved = self.pos;
            let ch = self.get(false);
            match ch {
                None | Some(')' | '|') => {
                    self.pos = saved;
                    break;
                }
                Some('\\') => seq.push(Some(self.escape(false)?)),
                Some('(') => {
                    if let Some(e) = self.paren()? {
                        seq.push(Some(e));
                    }
                }
                Some('[') => seq.push(Some(self.set()?)),
                Some(c @ ('?' | '*' | '+' | '{')) => {
                    let counts = if c == '{' { self.limited_quantifier()? } else { Some(()) };
                    if counts.is_some() {
                        self.apply_quantifier(&mut seq, saved)?;
                        seq.push(None);
                    } else {
                        match self.fuzzy()? {
                            Some(actually) => {
                                if actually {
                                    match seq.pop() {
                                        Some(Some(e)) => seq.push(Some(N::Fuzzy(Box::new(e)))),
                                        _ => return at("nothing for fuzzy constraint", saved),
                                    }
                                    seq.push(None);
                                }
                            }
                            None => seq.push(Some(N::chr(c))),
                        }
                    }
                }
                Some('.' | '^' | '$') => seq.push(Some(N::other())),
                Some(c) => seq.push(Some(N::chr(c))),
            }
        }
        Ok(N::Seq(seq.into_iter().flatten().collect()))
    }

    fn apply_quantifier(&mut self, seq: &mut Vec<Option<N>>, saved: usize) -> R<()> {
        let element = match seq.pop() {
            Some(Some(e)) => e,
            _ if !seq.is_empty() => return at("multiple repeat", saved),
            _ => return at("nothing to repeat", saved),
        };
        if matches!(element, N::Repeat(_)) {
            return at("multiple repeat", saved);
        }
        let s = self.pos;
        if !matches!(self.get(false), Some('?' | '+')) {
            self.pos = s;
        }
        // `min_count != 1 or max_count != 1` only changes the node, not what can fail later
        seq.push(Some(if element.is_empty() { element } else { N::Repeat(Box::new(element)) }));
        Ok(())
    }

    fn count(&mut self) -> String {
        self.get_while(|c| c.is_ascii_digit(), false)
    }

    /// `parse_limited_quantifier`: `None` when `{` is not a quantifier.
    fn limited_quantifier(&mut self) -> R<Option<()>> {
        let saved = self.pos;
        let min = self.count();
        let (lo, hi) = if self.matches(",") {
            let max = self.count();
            (digits_value(&min), (!max.is_empty()).then(|| digits_value(&max)))
        } else {
            if min.is_empty() {
                self.pos = saved;
                return Ok(None);
            }
            (digits_value(&min), Some(digits_value(&min)))
        };
        if !self.matches("}") {
            self.pos = saved;
            return Ok(None);
        }
        if lo >= UNLIMITED || hi.is_some_and(|h| h >= UNLIMITED) {
            return at("repeat count too big", saved);
        }
        if hi.is_some_and(|h| lo > h) {
            return at("min repeat greater than max repeat", saved);
        }
        Ok(Some(()))
    }

    // ---- fuzzy constraints ----

    /// `parse_fuzzy` after `{`: `None` when it is not one, else whether `is_actually_fuzzy`.
    fn fuzzy(&mut self) -> R<Option<bool>> {
        let saved = self.pos;
        let mut cons: HashMap<Option<char>, (i128, Option<i128>)> = HashMap::new();
        let mut cost = false;
        let r = (|| {
            self.fuzzy_item(&mut cons, &mut cost)?;
            while self.matches(",") {
                self.fuzzy_item(&mut cons, &mut cost)?;
            }
            Ok(())
        })();
        match r {
            Err(Er::Parse) => {
                self.pos = saved;
                return Ok(None);
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        if self.matches(":") {
            self.fuzzy_test()?;
        }
        if !self.matches("}") {
            return at("expected }", self.pos);
        }
        let zero = Some(&(0, Some(0)));
        let not = cons.get(&Some('e')) == zero || [Some('s'), Some('i'), Some('d')].iter().all(|k| cons.get(k) == zero);
        Ok(Some(!not))
    }

    fn fuzzy_item(&mut self, cons: &mut HashMap<Option<char>, (i128, Option<i128>)>, cost: &mut bool) -> R<()> {
        let saved = self.pos;
        match self.cost_constraint(cons) {
            Err(Er::Parse) => {
                self.pos = saved;
                self.cost_equation(cost)
            }
            r => r,
        }
    }

    fn constraint(cons: &HashMap<Option<char>, (i128, Option<i128>)>, ch: Option<char>) -> R<Option<char>> {
        if ch.is_some_and(|c| !"deis".contains(c)) || cons.contains_key(&ch) {
            return Err(Er::Parse);
        }
        Ok(ch)
    }

    fn compare(&mut self) -> Option<bool> {
        if self.matches("<=") {
            Some(true)
        } else if self.matches("<") {
            Some(false)
        } else {
            None
        }
    }

    fn cost_limit(&mut self) -> R<i128> {
        let pos = self.pos;
        let d = self.count();
        if d.is_empty() {
            return at("bad fuzzy cost limit", pos);
        }
        Ok(digits_value(&d) as i128)
    }

    fn cost_constraint(&mut self, cons: &mut HashMap<Option<char>, (i128, Option<i128>)>) -> R<()> {
        let saved = self.pos;
        match self.get(false) {
            Some(c) if c.is_ascii_alphabetic() => {
                let k = Self::constraint(cons, Some(c))?;
                match self.compare() {
                    None => {
                        cons.insert(k, (0, None));
                    }
                    Some(inc) => {
                        let pos = self.pos;
                        let max = self.cost_limit()? - i128::from(!inc);
                        if !(0..=0xFFFF_FFFF).contains(&max) {
                            return at("bad fuzzy cost limit", pos);
                        }
                        cons.insert(k, (0, Some(max)));
                    }
                }
                Ok(())
            }
            Some(c) if c.is_ascii_digit() => {
                self.pos = saved;
                let min = self.cost_limit()?;
                let Some(min_inc) = self.compare() else { return Err(Er::Parse) };
                let ch = self.get(false);
                let k = Self::constraint(cons, ch)?;
                let Some(max_inc) = self.compare() else { return Err(Er::Parse) };
                let pos = self.pos;
                let max = self.cost_limit()?;
                let (min, max) = (min + i128::from(!min_inc), max - i128::from(!max_inc));
                if !(0 <= min && min <= max) {
                    return at("bad fuzzy cost limit", pos);
                }
                cons.insert(k, (min, Some(max)));
                Ok(())
            }
            _ => Err(Er::Parse),
        }
    }

    fn cost_equation(&mut self, cost: &mut bool) -> R<()> {
        if *cost {
            return at("more than one cost equation", self.pos);
        }
        let mut terms = HashSet::new();
        self.cost_term(&mut terms)?;
        while self.matches("+") {
            self.cost_term(&mut terms)?;
        }
        let Some(inc) = self.compare() else { return Err(Er::Parse) };
        let d = self.count();
        if d.is_empty() {
            return Err(Er::Plain("invalid literal for int() with base 10: ''".into()));
        }
        let max = digits_value(&d) as i128 - i128::from(!inc);
        if !(0..=0xFFFF_FFFF).contains(&max) {
            return at("bad fuzzy cost limit", self.pos);
        }
        *cost = true;
        Ok(())
    }

    fn cost_term(&mut self, terms: &mut HashSet<Option<char>>) -> R<()> {
        self.count();
        let ch = self.get(false);
        if ch.is_some_and(|c| !"dis".contains(c)) {
            return Err(Er::Parse);
        }
        if !terms.insert(ch) {
            return at("repeated fuzzy cost", self.pos);
        }
        Ok(())
    }

    fn fuzzy_test(&mut self) -> R<()> {
        let saved = self.pos;
        match self.get(false) {
            Some('\\') => match self.escape(false)? {
                N::Leaf { .. } => Ok(()),
                _ => Err(Er::Unknown),
            },
            Some('.') => Ok(()),
            Some('[') => self.set().map(|_| ()),
            Some(c) if !"()|?*+{^$#".contains(c) => Ok(()),
            _ => at("expected character set", saved),
        }
    }

    // ---- groups and extensions ----

    fn paren(&mut self) -> R<Option<N>> {
        let saved = self.pos;
        let ch = self.get(true);
        if ch == Some('?') {
            let saved2 = self.pos;
            let ch = self.get(true);
            match ch {
                Some('<') => {
                    let saved3 = self.pos;
                    if let Some(c @ ('=' | '!')) = self.get(false) {
                        return self.lookaround(true, c == '=').map(Some);
                    }
                    self.pos = saved3;
                    return self.named_group().map(Some);
                }
                Some(c @ ('=' | '!')) => return self.lookaround(false, c == '=').map(Some),
                Some('P') => return self.extension().map(Some),
                Some('#') => return self.comment().map(|()| None),
                Some('(') => return self.conditional().map(Some),
                Some('>') => return Ok(Some(N::Atomic(Box::new(self.sub_then_close()?)))),
                Some('|') => return self.common().map(Some),
                Some(c) if c == 'R' || c.is_ascii_digit() => {
                    let group = if c == 'R' { G::Num(0) } else { G::Num(digits_value(&format!("{c}{}", self.count()))) };
                    self.expect(")")?;
                    return Ok(Some(N::Call { group, pos: saved2 }));
                }
                Some('&') => return self.call_named(saved2).map(Some),
                Some(c @ ('+' | '-')) if self.peek().is_some_and(|d| d.is_ascii_digit()) => return self.rel_call(c, saved2).map(Some),
                _ => {}
            }
            self.pos = saved2;
            return self.flags_subpattern();
        }
        if ch == Some('*') {
            let saved2 = self.pos;
            let word = self.get_while(|c| c != ')' && c != '>', false);
            match word.chars().next() {
                Some(c) if !c.is_ascii() && !letter(c) => return Err(Er::Unknown),
                Some(c) if c.is_ascii_alphabetic() || letter(c) => {
                    if !["FAIL", "F", "PRUNE", "SKIP"].contains(&word.as_str()) {
                        return at("unknown verb", saved2);
                    }
                    self.expect(")")?;
                    return Ok(Some(N::other()));
                }
                _ => {}
            }
        }
        self.pos = saved;
        let group = self.open_group(None);
        let sub = self.sub_then_close()?;
        self.open_groups.pop();
        Ok(Some(N::Group(group, Box::new(sub))))
    }

    fn named_group(&mut self) -> R<N> {
        let name = self.name(false)?;
        let G::Name(name) = name else { return Err(Er::Unknown) };
        let group = self.open_group(Some(&name));
        self.expect(">")?;
        let sub = self.sub_then_close()?;
        self.open_groups.pop();
        Ok(N::Group(group, Box::new(sub)))
    }

    fn extension(&mut self) -> R<N> {
        let saved = self.pos;
        match self.get(false) {
            Some('<') => self.named_group(),
            Some('=') => {
                let name = self.name(true)?;
                self.expect(")")?;
                if self.is_open_group(&name) {
                    return at("cannot refer to an open group", saved);
                }
                Ok(N::Ref { group: name, pos: saved })
            }
            Some('>' | '&') => self.call_named(saved),
            _ => {
                self.pos = saved;
                at("unknown extension", saved)
            }
        }
    }

    fn comment(&mut self) -> R<()> {
        let mut saved;
        loop {
            saved = self.pos;
            match self.get(true) {
                None | Some(')') => break,
                Some('\\') => {
                    self.get(true);
                }
                _ => {}
            }
        }
        self.pos = saved;
        self.expect(")")
    }

    fn lookaround(&mut self, behind: bool, positive: bool) -> R<N> {
        let sub = self.sub_then_close()?;
        Ok(N::Look { behind, positive, sub: Box::new(sub) })
    }

    fn conditional(&mut self) -> R<N> {
        let saved = self.pos;
        if self.get(false) == Some('?') {
            match self.get(false) {
                Some('=' | '!') => return self.look_conditional(),
                Some('<') => {
                    if let Some('=' | '!') = self.get(false) {
                        return self.look_conditional();
                    }
                }
                _ => {}
            }
            self.pos = saved;
            return at("expected lookaround conditional", self.pos);
        }
        self.pos = saved;
        let (group, yes, no) = self.scoped(|p| {
            let group = p.name(true)?;
            p.expect(")")?;
            let yes = p.sequence()?;
            let no = if p.matches("|") { p.sequence()? } else { N::Seq(Vec::new()) };
            p.expect(")")?;
            Ok((group, yes, no))
        })?;
        if yes.is_empty() && no.is_empty() {
            return Ok(N::Seq(Vec::new()));
        }
        Ok(N::Cond { group, yes: Box::new(yes), no: Box::new(no), pos: saved })
    }

    fn look_conditional(&mut self) -> R<N> {
        let sub = self.sub_then_close()?;
        let yes = self.sequence()?;
        let no = if self.matches("|") { self.sequence()? } else { N::Seq(Vec::new()) };
        self.expect(")")?;
        Ok(N::LookCond { sub: Box::new(sub), yes: Box::new(yes), no: Box::new(no) })
    }

    fn common(&mut self) -> R<N> {
        let initial = self.group_count;
        let outer = self.branch_groups.clone();
        let mut branches = vec![self.sequence()?];
        let mut fin = self.group_count;
        let mut used = std::mem::replace(&mut self.branch_groups, outer.clone());
        while self.matches("|") {
            self.group_count = initial;
            self.branch_groups = outer.clone();
            branches.push(self.sequence()?);
            fin = fin.max(self.group_count);
            used.extend(self.branch_groups.drain());
        }
        self.group_count = fin;
        self.branch_groups = outer;
        self.branch_groups.extend(used);
        self.expect(")")?;
        Ok(if branches.len() == 1 { branches.pop().unwrap_or(N::Seq(Vec::new())) } else { N::Branch(branches) })
    }

    fn rel_call(&mut self, sign: char, pos: usize) -> R<N> {
        let d = self.count();
        if d.is_empty() {
            return at("missing relative group number", self.pos);
        }
        let off = digits_value(&d) as i128;
        let count = self.group_count as i128;
        let group = if sign == '+' { count + off } else { count - off + 1 };
        if group <= 0 {
            return at("invalid relative group number", self.pos);
        }
        self.expect(")")?;
        Ok(N::Call { group: G::Num(group as u128), pos })
    }

    fn call_named(&mut self, pos: usize) -> R<N> {
        let group = self.name(false)?;
        self.expect(")")?;
        Ok(N::Call { group, pos })
    }

    fn flag_set(&mut self) -> u32 {
        let mut flags = 0;
        loop {
            let saved = self.pos;
            let mut name = String::new();
            if let Some(c) = self.get(false) {
                name.push(c);
                if let Some(d) = if c == 'V' { self.get(false) } else { None } {
                    name.push(d);
                }
            }
            match flag(&name) {
                Some(f) => flags |= f,
                None => {
                    self.pos = saved;
                    return flags;
                }
            }
        }
    }

    fn flags_subpattern(&mut self) -> R<Option<N>> {
        let mut on = self.flag_set();
        let off = if self.matches("-") {
            let off = self.flag_set();
            if off == 0 {
                return at("bad inline flags: no flags after '-'", self.pos);
            }
            off
        } else {
            0
        };
        if off & GLOBAL_FLAGS != 0 {
            return at("bad inline flags: cannot turn off global flag", self.pos);
        }
        if on & off != 0 {
            return at("bad inline flags: flag turned on and off", self.pos);
        }
        let new_global = on & !self.global & GLOBAL_FLAGS;
        if new_global != 0 {
            self.global |= new_global;
            return Err(Er::Unscoped);
        }
        on &= !GLOBAL_FLAGS;
        if self.matches(":") {
            return self
                .scoped(|p| {
                    p.flags = (p.flags | on) & !off;
                    if p.flags & ALL_ENCODINGS != 0 {
                        p.flags = (p.flags & !ALL_ENCODINGS) | on;
                    }
                    p.ignore_space = p.flags & VERBOSE != 0;
                    let sub = p.pattern()?;
                    p.expect(")")?;
                    Ok(sub)
                })
                .map(Some);
        }
        if self.matches(")") {
            self.flags = (self.flags | on) & !off;
            self.ignore_space = self.flags & VERBOSE != 0;
            return Ok(None);
        }
        at("unknown extension", self.pos)
    }

    /// `parse_name`.
    fn name(&mut self, allow_numeric: bool) -> R<G> {
        let name = self.get_while(|c| c != ')' && c != '>', false);
        if name.is_empty() {
            return at("missing group name", self.pos);
        }
        if !name.chars().all(|c| c.is_ascii() || letter(c)) {
            return Err(Er::Unknown);
        }
        if name.bytes().all(|b| b.is_ascii_digit()) {
            let n = digits_value(&name);
            if !allow_numeric || n < 1 {
                return at("bad character in group name", self.pos);
            }
            return Ok(G::Num(n));
        }
        let mut b = name.chars();
        let ident = b.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || letter(c)) && b.all(|c| c.is_ascii_alphanumeric() || c == '_' || letter(c));
        if !ident {
            return at("bad character in group name", self.pos);
        }
        Ok(G::Name(name))
    }

    // ---- escapes ----

    fn escape(&mut self, in_set: bool) -> R<N> {
        let saved_ignore = self.ignore_space;
        self.ignore_space = false;
        let ch = self.get(false);
        self.ignore_space = saved_ignore;
        let Some(ch) = ch else { return at("bad escape (end of pattern)", self.pos) };
        match ch {
            'x' | 'u' | 'U' => self.hex_escape(ch, match ch { 'x' => 2, 'u' => 4, _ => 8 }),
            'g' if !in_set => {
                let saved = self.pos;
                match self.group_ref() {
                    Ok(n) => Ok(n),
                    Err(Er::At(..)) => {
                        self.pos = saved;
                        Ok(N::chr('g'))
                    }
                    Err(e) => Err(e),
                }
            }
            'G' | 'X' if !in_set => Ok(N::other()),
            'R' if !in_set => Ok(N::Atomic(Box::new(N::other()))),
            'L' if !in_set => {
                self.expect("<")?;
                self.name(true)?;
                self.expect(">")?;
                at("undefined named list", self.pos)
            }
            'N' => self.named_char(),
            'p' | 'P' => self.property(ch == 'p'),
            c if c.is_ascii_alphabetic() => {
                if !in_set && "AbBKmMZz".contains(c) {
                    return Ok(N::other());
                }
                if "dDhsSwW".contains(c) {
                    return Ok(N::Leaf { ch: None, positive: true });
                }
                // CHARACTER_ESCAPES: the control character itself (a range compares its code)
                if let Some(i) = "abfnrtv".find(c) {
                    return Ok(N::Leaf { ch: Some([7, 8, 12, 10, 13, 9, 11][i]), positive: true });
                }
                at(format!("bad escape \\{c}"), self.pos)
            }
            c if c.is_ascii_digit() => self.numeric_escape(c, in_set),
            c => Ok(N::chr(c)),
        }
    }

    fn numeric_escape(&mut self, ch: char, in_set: bool) -> R<N> {
        if in_set || ch == '0' {
            return self.octal_escape(ch);
        }
        let mut digits = ch.to_string();
        let mut saved = self.pos;
        if let Some(c) = self.get(false).filter(char::is_ascii_digit) {
            digits.push(c);
            saved = self.pos;
            let next = self.get(false);
            if digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) && next.is_some_and(|c| ('0'..='7').contains(&c)) {
                return Ok(N::other());
            }
        }
        self.pos = saved;
        let group = G::Num(digits_value(&digits));
        if self.is_open_group(&group) {
            return at("cannot refer to an open group", self.pos);
        }
        Ok(N::Ref { group, pos: self.pos })
    }

    fn octal_escape(&mut self, first: char) -> R<N> {
        let mut digits = first.to_string();
        let mut saved = self.pos;
        let mut ch = self.get(false);
        while digits.len() < 3 && ch.is_some_and(|c| ('0'..='7').contains(&c)) {
            digits.extend(ch);
            saved = self.pos;
            ch = self.get(false);
        }
        self.pos = saved;
        match u32::from_str_radix(&digits, 8) {
            Ok(v) => Ok(N::Leaf { ch: Some(v), positive: true }),
            Err(_) if ('0'..='7').contains(&first) => at(format!("incomplete escape \\{digits}"), self.pos),
            Err(_) => at(format!("bad escape \\{first}"), self.pos),
        }
    }

    fn hex_escape(&mut self, esc: char, len: usize) -> R<N> {
        let saved = self.pos;
        let mut digits = String::new();
        for _ in 0..len {
            match self.get(false).filter(char::is_ascii_hexdigit) {
                Some(c) => digits.push(c),
                None => return at(format!("incomplete escape \\{esc}{digits}"), saved),
            }
        }
        match u32::from_str_radix(&digits, 16) {
            Ok(v) if v < 0x110000 => Ok(N::Leaf { ch: Some(v), positive: true }),
            _ => at(format!("bad hex escape \\{esc}{digits}"), saved),
        }
    }

    fn group_ref(&mut self) -> R<N> {
        self.expect("<")?;
        let saved = self.pos;
        let name = self.name(true)?;
        self.expect(">")?;
        if self.is_open_group(&name) {
            return at("cannot refer to an open group", self.pos);
        }
        Ok(N::Ref { group: name, pos: saved })
    }

    fn named_char(&mut self) -> R<N> {
        let saved = self.pos;
        if self.matches("{") {
            let name = self.get_while(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-', true);
            if self.matches("}") {
                if name.is_empty() {
                    return at("undefined character name", self.pos);
                }
                // `unicodedata.lookup`: no name table here
                return Err(Er::Unknown);
            }
        }
        self.pos = saved;
        Ok(N::chr('N'))
    }

    fn property(&mut self, positive: bool) -> R<N> {
        let saved = self.pos;
        let ch = self.get(false);
        if ch == Some('{') {
            self.matches("^");
            let (prop, name) = self.property_name();
            if self.matches("}") {
                lookup_property(prop.as_deref(), &name, false, self.pos)?;
                return Ok(N::other());
            }
        } else if ch.is_some_and(|c| "CLMNPSZ".contains(c)) {
            return Ok(N::other());
        }
        self.pos = saved;
        Ok(N::chr(if positive { 'p' } else { 'P' }))
    }

    fn property_name(&mut self) -> (Option<String>, String) {
        let name = self.get_while(|c| c.is_ascii_alphanumeric() || " &_-.".contains(c), false);
        let mut saved = self.pos;
        let ch = self.get(false);
        let out = if ch.is_some_and(|c| ":=".contains(c)) {
            let value = self.get_while(|c| c.is_ascii_alphanumeric() || " &_-./".contains(c), false);
            let value = value.trim_matches(' ').to_string();
            if value.is_empty() {
                (None, name)
            } else {
                saved = self.pos;
                (Some(name), value)
            }
        } else {
            (None, name)
        };
        self.pos = saved;
        out
    }

    // ---- sets ----

    fn set(&mut self) -> R<N> {
        let saved_ignore = self.ignore_space;
        self.ignore_space = false;
        let r = (|| {
            self.matches("^");
            if self.v1() {
                self.set_union()?;
            } else {
                self.set_imp_union()?;
            }
            if !self.matches("]") {
                return at("missing ]", self.pos);
            }
            Ok(())
        })();
        self.ignore_space = saved_ignore;
        r.map(|()| N::other())
    }

    /// The set operations of VERSION1 (`||`, `~~`, `&&`, `--`, loosest first).
    fn set_union(&mut self) -> R<(Option<u32>, bool)> {
        self.set_op(0)
    }

    fn set_op(&mut self, level: usize) -> R<(Option<u32>, bool)> {
        const OPS: [&str; 4] = ["||", "~~", "&&", "--"];
        let mut first = if level == 3 { self.set_imp_union()? } else { self.set_op(level + 1)? };
        let mut more = false;
        while self.matches(OPS[level]) {
            more = true;
            if level == 3 {
                self.set_imp_union()?;
            } else {
                self.set_op(level + 1)?;
            }
        }
        if more {
            first = (None, true);
        }
        Ok(first)
    }

    fn set_imp_union(&mut self) -> R<(Option<u32>, bool)> {
        let first = self.set_member()?;
        let mut more = false;
        loop {
            let saved = self.pos;
            if self.matches("]") {
                self.pos = saved;
                break;
            }
            if self.v1() && ["||", "~~", "&&", "--"].iter().any(|op| self.matches(op)) {
                self.pos = saved;
                break;
            }
            self.set_member()?;
            more = true;
        }
        Ok(if more { (None, true) } else { first })
    }

    /// An item as `(Character value, positive)`; `None` for every other kind.
    fn set_member(&mut self) -> R<(Option<u32>, bool)> {
        let start = self.set_item()?;
        let saved1 = self.pos;
        let (Some(lo), true) = start else { return Ok(start) };
        if !self.matches("-") {
            return Ok(start);
        }
        let saved2 = self.pos;
        if self.v1() && self.matches("-") {
            self.pos = saved1;
            return Ok(start);
        }
        if self.matches("]") {
            self.pos = saved2;
            return Ok((None, true));
        }
        let end = self.set_item()?;
        let (Some(hi), true) = end else { return Ok((None, true)) };
        if lo > hi {
            return at("bad character range", self.pos);
        }
        Ok(if lo == hi { start } else { (None, true) })
    }

    fn set_item(&mut self) -> R<(Option<u32>, bool)> {
        if self.matches("\\") {
            return Ok(match self.escape(true)? {
                N::Leaf { ch, positive } => (ch, positive),
                _ => (None, true),
            });
        }
        let saved = self.pos;
        if self.matches("[:") {
            match self.posix_class() {
                Err(Er::Parse) => self.pos = saved,
                r => return r.map(|()| (None, true)),
            }
        }
        if self.v1() && self.matches("[") {
            let negate = self.matches("^");
            let item = self.set_union()?;
            if !self.matches("]") {
                return at("missing ]", self.pos);
            }
            return Ok((item.0, item.1 != negate));
        }
        match self.get(false) {
            Some(c) => Ok((Some(c as u32), true)),
            None => at("unterminated character set", self.pos),
        }
    }

    fn posix_class(&mut self) -> R<()> {
        self.matches("^");
        let (prop, name) = self.property_name();
        if !self.matches(":]") {
            return Err(Er::Parse);
        }
        lookup_property(prop.as_deref(), &name, true, self.pos)
    }

    // ---- fix_groups ----

    fn resolve(&self, g: &G) -> Option<i128> {
        match g {
            G::Num(n) => Some(*n as i128),
            G::Name(s) => self.group_index.get(s).map(|g| *g as i128),
        }
    }

    fn fix(&mut self, n: &N, rev: bool, fuz: bool, calls: &mut Vec<(i128, bool, bool)>) -> R<()> {
        let count = self.group_count as i128;
        match n {
            N::Leaf { .. } => Ok(()),
            N::Seq(v) | N::Branch(v) => v.iter().try_for_each(|x| self.fix(x, rev, fuz, calls)),
            N::Group(g, sub) => {
                self.defined.insert(*g);
                self.fix(sub, rev, fuz, calls)
            }
            N::Repeat(s) | N::Atomic(s) => self.fix(s, rev, fuz, calls),
            N::Fuzzy(s) => self.fix(s, rev, true, calls),
            N::Look { behind, sub, .. } => self.fix(sub, *behind, fuz, calls),
            N::LookCond { sub, yes, no, .. } => {
                self.fix(sub, rev, fuz, calls)?;
                self.fix(yes, rev, fuz, calls)?;
                self.fix(no, rev, fuz, calls)
            }
            N::Cond { group, yes, no, pos } => {
                let g = match (self.resolve(group), group) {
                    (Some(g), _) => g,
                    (None, G::Name(s)) if s == "DEFINE" => 0,
                    _ => return at("unknown group", *pos),
                };
                if !(0..=count).contains(&g) {
                    return at("invalid group reference", *pos);
                }
                self.fix(yes, rev, fuz, calls)?;
                self.fix(no, rev, fuz, calls)
            }
            N::Ref { group, pos } => {
                let Some(g) = self.resolve(group) else { return at("unknown group", *pos) };
                if !(1..=count).contains(&g) {
                    return at("invalid group reference", *pos);
                }
                Ok(())
            }
            N::Call { group, pos } => {
                let Some(g) = self.resolve(group) else { return at("invalid group reference", *pos) };
                if !(0..=count).contains(&g) {
                    return at("unknown group", *pos);
                }
                if g > 0 {
                    // `open_group_count[group]`: a number a branch reset skipped raises KeyError
                    match self.open_group_count.get(&(g as i64)) {
                        None => return Err(Er::Plain(g.to_string())),
                        Some(c) if *c > 1 => return at("ambiguous group reference", *pos),
                        _ => {}
                    }
                }
                calls.push((g, rev, fuz));
                Ok(())
            }
        }
    }
}

// ---- Unicode property names ----

struct Props {
    /// property name → index of its value set; `usize::MAX` for the binary set.
    names: HashMap<&'static str, usize>,
    values: Vec<HashSet<&'static str>>,
}

fn props() -> &'static Props {
    static P: OnceLock<Props> = OnceLock::new();
    P.get_or_init(|| {
        let raw = crate::lzma::decode_raw(include_bytes!("../data/regex-props.lzma"), 17843).expect("embedded regex properties");
        let text: &'static str = Box::leak(String::from_utf8(raw).expect("embedded regex properties").into_boxed_str());
        let mut p = Props { names: HashMap::new(), values: Vec::new() };
        for line in text.lines() {
            let Some((names, values)) = line.split_once('|') else { continue };
            let id = if values == "=B" {
                usize::MAX
            } else {
                p.values.push(values.split(' ').filter(|v| !v.is_empty()).collect());
                p.values.len() - 1
            };
            for n in names.split(' ') {
                p.names.insert(n, id);
            }
        }
        p
    })
}

const BINARY: [&str; 8] = ["YES", "Y", "NO", "N", "TRUE", "T", "FALSE", "F"];

fn has_value(p: &Props, prop: &str, value: &str) -> Option<bool> {
    match *p.names.get(prop)? {
        usize::MAX => Some(BINARY.contains(&value)),
        i => Some(p.values.get(i).is_some_and(|v| v.contains(value))),
    }
}

/// `lookup_property`, as far as it can fail.
fn lookup_property(prop: Option<&str>, value: &str, posix: bool, pos: usize) -> R<()> {
    let p = props();
    let prop = match prop.filter(|s| !s.is_empty()) {
        Some(s) => Some(standardise(s)?),
        None => None,
    };
    let mut value = standardise(value)?;
    if prop.as_deref() == Some("GENERALCATEGORY") && value == "ASSIGNED" {
        value = "UNASSIGNED".into();
    }
    if posix && prop.is_none() && ["ALNUM", "DIGIT", "PUNCT", "XDIGIT"].contains(&value.as_str()) {
        value = format!("POSIX{value}");
    }
    if let Some(prop) = prop {
        return match has_value(p, &prop, &value) {
            None => at("unknown property", pos),
            Some(false) => at("unknown property value", pos),
            Some(true) => Ok(()),
        };
    }
    if ["GC", "SCRIPT", "BLOCK"].iter().any(|g| has_value(p, g, &value) == Some(true)) || p.names.contains_key(value.as_str()) {
        return Ok(());
    }
    if let Some(rest) = value.strip_prefix("IS") {
        if p.names.get(rest).is_some_and(|i| *i == usize::MAX || p.values.get(*i).is_some_and(|v| v.contains("YES"))) {
            return Ok(());
        }
        if has_value(p, "SCRIPT", rest) == Some(true) {
            return Ok(());
        }
    }
    match value.strip_prefix("IN") {
        Some(rest) if has_value(p, "BLOCK", rest) == Some(true) => Ok(()),
        _ => at("unknown property", pos),
    }
}

/// `standardise_name`: a number as its reduced fraction (`numeric_to_rational`), else the letters upper-cased
/// without `_`, `-` and spaces. A number too large for an integer escapes as Python's OverflowError.
fn standardise(name: &str) -> R<String> {
    if let Some(n) = numeric_to_rational(name)? {
        return Ok(n);
    }
    Ok(name.chars().filter(|c| !"_- ".contains(*c)).collect::<String>().to_ascii_uppercase())
}

/// Python's `float()` on the ASCII text a property name can hold.
fn py_float(s: &str) -> Option<f64> {
    let t = s.trim_matches(' ');
    let body = t.strip_prefix(['-', '+']).unwrap_or(t);
    let lower = body.to_ascii_lowercase();
    if ["inf", "infinity", "nan"].contains(&lower.as_str()) {
        return t.to_ascii_lowercase().replace("infinity", "inf").parse().ok();
    }
    // digits, one optional point, an optional exponent; `_` only between two digits
    let b = body.as_bytes();
    for (i, c) in b.iter().enumerate() {
        let ok = match c {
            b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-' => true,
            b'_' => i > 0 && i + 1 < b.len() && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit(),
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    let clean: String = t.chars().filter(|c| *c != '_').collect();
    if clean.contains(['i', 'n', 'I', 'N']) {
        return None;
    }
    clean.parse().ok()
}

fn float_to_rational(f: f64) -> R<(i128, i128)> {
    if f.is_infinite() {
        return Err(Er::Plain("cannot convert float infinity to integer".into()));
    }
    if f.is_nan() {
        return Err(Er::Parse);
    }
    if f.abs() >= 1e30 {
        // exact integers far beyond any property value: no table entry can match
        return Err(Er::Unknown);
    }
    let int = f.trunc();
    let err = f - int;
    if err.abs() < 0.0001 {
        return Ok((int as i128, 1));
    }
    let (den, num) = float_to_rational(1.0 / err)?;
    Ok(((int as i128).saturating_mul(den).saturating_add(num), den))
}

/// `numeric_to_rational`: `Ok(None)` when Python's attempt ends in ValueError or ZeroDivisionError.
fn numeric_to_rational(s: &str) -> R<Option<String>> {
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", s),
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let f = match parts.as_slice() {
        [a, b] => match (py_float(a), py_float(b)) {
            (Some(_), Some(0.0)) => return Ok(None),
            (Some(n), Some(d)) => n / d,
            _ => return Ok(None),
        },
        [a] => match py_float(a) {
            Some(f) => f,
            None => return Ok(None),
        },
        _ => return Ok(None),
    };
    let (num, den) = match float_to_rational(f) {
        Ok(x) => x,
        Err(Er::Parse) => return Ok(None),
        Err(Er::Unknown) => return Ok(Some("#".into())),
        Err(e) => return Err(e),
    };
    let r = format!("{sign}{num}/{den}");
    Ok(Some(r.strip_suffix("/1").map_or(r.clone(), str::to_string)))
}

#[cfg(test)]
mod tests {
    use super::compile_error;

    /// One pattern per kind of answer, each answer from regex 2026.12.6 itself (an isolated user, cfn-lint's venv;
    /// snip79/gen79.py sets A and B). `\N{name}` with a real name stays silent (no name table).
    #[test]
    fn mrab_regex_answers() {
        let cases: &[(&str, Option<&str>)] = &[
            ("(?au)", Some("ASCII, LOCALE and UNICODE flags are mutually incompatible")),
            ("é", None),
            ("(?<}", Some("bad character in group name at position 4")),
            ("[z-a]", Some("bad character range at position 4")),
            ("\\", Some("bad escape (end of pattern) at position 1")),
            ("[\\8]", Some("bad escape \\8 at position 3")),
            ("[\\9(?i)u", Some("bad escape \\9 at position 3")),
            ("(?<n>[\\G{", Some("bad escape \\G at position 8")),
            ("[:\\K[\\d-z]", Some("bad escape \\K at position 4")),
            ("[^\\L<x>", Some("bad escape \\L at position 4")),
            ("d[^7(*F)~~\\M", Some("bad escape \\M at position 12")),
            ("[.\\R", Some("bad escape \\R at position 4")),
            (",[^(ab)u\\X", Some("bad escape \\X at position 10")),
            ("\\e", Some("bad escape \\e at position 2")),
            ("日[\\g<", Some("bad escape \\g at position 4")),
            ("[:N\\m0(?u)[\\g<", Some("bad escape \\m at position 5")),
            ("\\q", Some("bad escape \\q at position 2")),
            ("\\X[Z(*X)b{,}\\z\\g<1>", Some("bad escape \\z at position 14")),
            ("{d<}", Some("bad fuzzy cost limit at position 3")),
            ("\\U00110000", Some("bad hex escape \\U00110000 at position 2")),
            ("(?-r)", Some("bad inline flags: cannot turn off global flag at position 4")),
            ("(?i-i)", Some("bad inline flags: flag turned on and off at position 5")),
            ("(?-)", Some("bad inline flags: no flags after '-' at position 3")),
            ("\\p{inf}", Some("cannot convert float infinity to integer")),
            ("Z(>\\1", Some("cannot refer to an open group at position 5")),
            ("(?(?>", Some("expected lookaround conditional at position 3")),
            ("{d", Some("expected } at position 2")),
            ("\\U", Some("incomplete escape \\U at position 2")),
            ("7\\U6!|x", Some("incomplete escape \\U6 at position 3")),
            ("B#a\\UB", Some("incomplete escape \\UB at position 5")),
            ("\\u", Some("incomplete escape \\u at position 2")),
            ("-\\u0(?>b(?P=", Some("incomplete escape \\u0 at position 3")),
            ("\\u12", Some("incomplete escape \\u12 at position 2")),
            ("\\u120\\1}", Some("incomplete escape \\u120 at position 2")),
            ("]\\u121", Some("incomplete escape \\u121 at position 3")),
            ("\\u122", Some("incomplete escape \\u122 at position 2")),
            ("d5\\u123", Some("incomplete escape \\u123 at position 4")),
            ("bx\\u124(", Some("incomplete escape \\u124 at position 4")),
            ("\\\\.P3\\u125", Some("incomplete escape \\u125 at position 7")),
            ("5\\u126(?<!", Some("incomplete escape \\u126 at position 3")),
            ("9\\u127", Some("incomplete escape \\u127 at position 3")),
            ("9\\u128(ab)5", Some("incomplete escape \\u128 at position 3")),
            ("\\u129!", Some("incomplete escape \\u129 at position 2")),
            ("\\u12A", Some("incomplete escape \\u12A at position 2")),
            ("--\\u12B", Some("incomplete escape \\u12B at position 4")),
            ("日#c\n\\u12D", Some("incomplete escape \\u12D at position 6 (line 2, column 3)")),
            ("_\\u12a(?<", Some("incomplete escape \\u12a at position 3")),
            ("\\u12b", Some("incomplete escape \\u12b at position 2")),
            ("8\\u12d", Some("incomplete escape \\u12d at position 3")),
            ("\\x{41}", Some("incomplete escape \\x at position 2")),
            ("\\x4", Some("incomplete escape \\x4 at position 2")),
            ("\\8", Some("invalid group reference at position 2")),
            ("{2d<", Some("invalid literal for int() with base 10: ''")),
            ("(?-1)", Some("invalid relative group number at position 4")),
            ("{2,1}", Some("min repeat greater than max repeat at position 1")),
            ("(", Some("missing ) at position 1")),
            ("(?<é", Some("missing > at position 4")),
            ("(?&", Some("missing group name at position 3")),
            ("\\d+*", Some("multiple repeat at position 3")),
            ("{d}", Some("nothing for fuzzy constraint at position 0")),
            ("+", Some("nothing to repeat at position 0")),
            ("{4294967295}", Some("repeat count too big at position 1")),
            (")", Some("unbalanced parenthesis at position 0")),
            ("\\N{}", Some("undefined character name at position 4")),
            ("\\L<x>", Some("undefined named list at position 5")),
            ("(?", Some("unknown extension at position 2")),
            ("(?1)", Some("unknown group at position 2")),
            ("\\p{x=y}", Some("unknown property at position 7")),
            ("(*w", Some("unknown verb at position 2")),
            ("[", Some("unterminated character set at position 1")),
        ];
        for (p, want) in cases {
            assert_eq!(compile_error(p).as_deref(), *want, "{p:?}");
        }
        assert_eq!(compile_error("\\N{LATIN SMALL LETTER A}"), None);
    }
}
