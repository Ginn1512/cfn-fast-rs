//! A small backtracking regex engine with Python `re.search` semantics, for the patterns cfn-lint's schemas use.
//!
//! Why not a regex crate: Python's `$` also matches before a final newline and `.` never matches one; a
//! general-purpose crate would need wrappers to agree, and costs far more binary than this file. Anything this engine
//! does not understand is reported as unsupported, so a caller can stay silent instead of guessing.
//!
//! Supported: literals and escapes, `.`, classes `[...]` (ranges, negation, `\d \w \s`), `^ $ \A \Z \b \B`, groups
//! `(...)` `(?:...)`, lookahead `(?=...)` `(?!...)`, alternation, and greedy or lazy `* + ? {m} {m,} {m,n} {,n}`.
//! Inline flags `(?i)` `(?s)` as the `regex` module (VERSION0) reads them: from where they stand to the end of the
//! enclosing group, never backwards (`x(?i)Y` does not match `XY`).

#[derive(Debug)]
enum Item {
    Lit(char),
    /// a literal under `(?i)`: any character with the same simple case fold
    Fold(char),
    Any,
    Class(Box<Class>),
    Start,
    End,
    AbsStart,
    AbsEnd,
    WordBoundary(bool),
    Group(Vec<Vec<Item>>),
    /// (negated, lookbehind width, alternatives): a lookahead has no width
    Look(bool, Option<usize>, Vec<Vec<Item>>),
    Rep(Box<Item>, usize, usize, bool),
}

#[derive(Debug, Default)]
struct Class {
    neg: bool,
    ranges: Vec<(char, char)>,
    sets: Vec<(char, bool)>, // ('d' | 'w' | 's', negated)
    icase: bool,
}

/// One character of a one-to-one case mapping, or none (`ß` upper-cases to `SS`).
fn single(mut it: impl Iterator<Item = char>) -> Option<char> {
    let c = it.next();
    if it.next().is_some() { None } else { c }
}

/// The simple case fold: `K` (Kelvin) and `k` agree, so do `ſ` and `s`.
fn fold(c: char) -> char {
    let u = single(c.to_uppercase()).unwrap_or(c);
    single(u.to_lowercase()).unwrap_or(u)
}

#[derive(Debug)]
pub struct Regex {
    alts: Vec<Vec<Item>>,
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Combining marks (Mn, Mc, Me) and letter-like symbols that `char::is_alphabetic` takes in but `\p{L}` does not.
const NOT_LETTER: [(char, char); 16] = [
    ('\u{0300}', '\u{036F}'), ('\u{0483}', '\u{0489}'), ('\u{0591}', '\u{05C7}'), ('\u{0610}', '\u{061A}'), ('\u{064B}', '\u{065F}'),
    ('\u{0670}', '\u{0670}'), ('\u{06D6}', '\u{06ED}'), ('\u{0900}', '\u{0903}'), ('\u{093A}', '\u{094F}'), ('\u{0951}', '\u{0957}'),
    ('\u{0962}', '\u{0963}'), ('\u{1AB0}', '\u{1AFF}'), ('\u{1DC0}', '\u{1DFF}'), ('\u{20D0}', '\u{20FF}'), ('\u{24B6}', '\u{24E9}'),
    ('\u{FE20}', '\u{FE2F}'),
];

fn in_set(set: char, c: char) -> bool {
    match set {
        'd' => c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric()),
        'w' => is_word(c),
        // `\p{L}` (letters), `\p{N}` (Nd, Nl, No: `char::is_numeric`), `\p{Z}` (Zs, Zl, Zp) of the `regex` module
        'L' => c.is_alphabetic() && !c.is_numeric() && !NOT_LETTER.iter().any(|&(a, b)| a <= c && c <= b),
        'N' => c.is_numeric(),
        'Z' => matches!(c, ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'),
        _ => c.is_whitespace() || ('\x1c'..='\x1f').contains(&c),
    }
}

impl Class {
    fn matches(&self, c: char) -> bool {
        let hit = |c: char| self.ranges.iter().any(|&(a, b)| a <= c && c <= b) || self.sets.iter().any(|&(s, neg)| in_set(s, c) != neg);
        let f = fold(c);
        let hit = hit(c) || (self.icase && [f, single(f.to_uppercase()).unwrap_or(f), single(c.to_lowercase()).unwrap_or(c), single(c.to_uppercase()).unwrap_or(c)].into_iter().any(hit));
        hit != self.neg
    }
}

struct Parser {
    p: Vec<char>,
    i: usize,
    icase: bool,
    dotall: bool,
}

type Res<T> = Result<T, String>;

impl Parser {
    fn peek(&self) -> Option<char> {
        self.p.get(self.i).copied()
    }

    fn alts(&mut self) -> Res<Vec<Vec<Item>>> {
        let mut alts = vec![self.seq()?];
        while self.peek() == Some('|') {
            self.i += 1;
            alts.push(self.seq()?);
        }
        Ok(alts)
    }

    fn seq(&mut self) -> Res<Vec<Item>> {
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            out.push(self.quantified(atom)?);
        }
        Ok(out)
    }

    /// `{m}`, `{m,}`, `{m,n}` or `{,n}` at the cursor, without consuming it. Python reads any other `{` as a literal.
    fn braces(&self) -> Option<(usize, usize, usize)> {
        let rest: String = self.p[self.i..].iter().take_while(|&&c| c != '}').collect();
        if self.p.get(self.i + rest.len()) != Some(&'}') || !rest.starts_with('{') {
            return None;
        }
        let body = &rest[1..];
        let num = |s: &str| if s.is_empty() { Some(None) } else if s.chars().all(|c| c.is_ascii_digit()) { s.parse().ok().map(Some) } else { None };
        let (lo, hi) = match body.split_once(',') {
            Some((a, b)) => (num(a)?, num(b)?),
            None => {
                let n = num(body)??;
                (Some(n), Some(n))
            }
        };
        if lo.is_none() && hi.is_none() && !body.contains(',') {
            return None;
        }
        Some((lo.unwrap_or(0), hi.unwrap_or(usize::MAX), rest.chars().count() + 1))
    }

    fn quantified(&mut self, atom: Item) -> Res<Item> {
        let (lo, hi) = match self.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => match self.braces() {
                Some((lo, hi, width)) => {
                    self.i += width - 1;
                    (lo, hi)
                }
                None => return Ok(atom),
            },
            _ => return Ok(atom),
        };
        self.i += 1;
        if matches!(atom, Item::Start | Item::End | Item::AbsStart | Item::AbsEnd | Item::WordBoundary(_) | Item::Look(..)) {
            return Err("nothing to repeat".into());
        }
        let greedy = if self.peek() == Some('?') {
            self.i += 1;
            false
        } else {
            true
        };
        if matches!(self.peek(), Some('*' | '+' | '?')) {
            return Err("multiple repeat".into());
        }
        Ok(Item::Rep(Box::new(atom), lo, hi, greedy))
    }

    fn escape(&mut self, in_class: bool) -> Res<Result<char, Item>> {
        let c = self.peek().ok_or("bad escape (end of pattern)")?;
        self.i += 1;
        Ok(Ok(match c {
            'd' | 'w' | 's' | 'D' | 'W' | 'S' => {
                let set = Class { sets: vec![(c.to_ascii_lowercase(), c.is_ascii_uppercase())], ..Class::default() };
                return Ok(Err(Item::Class(Box::new(set))));
            }
            // `\p{L}`, `\p{N}`, `\p{Z}` (and `\P{...}`, or the one-letter `\pL`): other names are not supported
            'p' | 'P' => {
                let name: String = if self.peek() == Some('{') {
                    let end = self.p[self.i..].iter().position(|&x| x == '}').ok_or("bad escape \\p")?;
                    let n = self.p[self.i + 1..self.i + end].iter().collect();
                    self.i += end + 1;
                    n
                } else {
                    let n = self.peek().ok_or("bad escape \\p")?;
                    self.i += 1;
                    n.to_string()
                };
                let set = match name.as_str() {
                    "L" | "Letter" => 'L',
                    "N" | "Number" => 'N',
                    "Z" | "Separator" => 'Z',
                    _ => return Err(format!("unsupported property \\p{{{name}}}")),
                };
                let cls = Class { sets: vec![(set, c == 'P')], ..Class::default() };
                return Ok(Err(Item::Class(Box::new(cls))));
            }
            'b' if !in_class => return Ok(Err(Item::WordBoundary(true))),
            'B' if !in_class => return Ok(Err(Item::WordBoundary(false))),
            'A' if !in_class => return Ok(Err(Item::AbsStart)),
            'Z' if !in_class => return Ok(Err(Item::AbsEnd)),
            'b' => '\x08',
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'f' => '\x0c',
            'v' => '\x0b',
            'a' => '\x07',
            'x' | 'u' | 'U' => {
                let n = match c {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let hex: String = self.p.get(self.i..self.i + n).ok_or("bad escape")?.iter().collect();
                self.i += n;
                char::from_u32(u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?).ok_or("bad escape")?
            }
            '0'..='9' => return Err("backreferences and octal escapes are not supported".into()),
            c if c.is_ascii_alphanumeric() => return Err(format!("bad escape \\{c}")),
            c => c,
        }))
    }

    fn class(&mut self) -> Res<Item> {
        let mut cls = Class { icase: self.icase, ..Class::default() };
        if self.peek() == Some('^') {
            cls.neg = true;
            self.i += 1;
        }
        let mut first = true;
        loop {
            let c = self.peek().ok_or("unterminated character set")?;
            self.i += 1;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                match self.escape(true)? {
                    Ok(ch) => ch,
                    Err(Item::Class(set)) => {
                        cls.sets.extend(set.sets);
                        continue;
                    }
                    Err(_) => return Err("bad escape in class".into()),
                }
            } else {
                c
            };
            if self.peek() == Some('-') && self.p.get(self.i + 1).is_some_and(|&n| n != ']') {
                self.i += 1;
                let h = self.peek().ok_or("unterminated character set")?;
                self.i += 1;
                let hi = if h == '\\' {
                    self.escape(true)?.map_err(|_| "bad character range".to_string())?
                } else {
                    h
                };
                if hi < lo {
                    return Err("bad character range".into());
                }
                cls.ranges.push((lo, hi));
            } else {
                cls.ranges.push((lo, lo));
            }
        }
        Ok(Item::Class(Box::new(cls)))
    }

    fn atom(&mut self) -> Res<Item> {
        let c = self.peek().ok_or("unexpected end")?;
        self.i += 1;
        Ok(match c {
            '(' => {
                // `(?i)`, `(?s)`, `(?is)`: flags from here to the end of the enclosing group
                let flags: String = self.p[self.i..].iter().skip(1).take_while(|c| c.is_ascii_alphabetic()).collect();
                if self.peek() == Some('?') && !flags.is_empty() && self.p.get(self.i + 1 + flags.len()) == Some(&')') {
                    if !flags.chars().all(|f| f == 'i' || f == 's') {
                        return Err("unsupported flag".into());
                    }
                    self.i += 2 + flags.len();
                    self.icase |= flags.contains('i');
                    self.dotall |= flags.contains('s');
                    return Ok(Item::Group(vec![Vec::new()]));
                }
                let (look, behind) = if self.peek() == Some('?') {
                    let kind = self.p.get(self.i + 1).copied();
                    let behind = kind == Some('<');
                    self.i += 2 + behind as usize;
                    let kind = if behind { self.p.get(self.i - 1).copied().filter(|c| "=!".contains(*c)) } else { kind };
                    (match kind {
                        Some(':') if !behind => None,
                        Some('=') => Some(false),
                        Some('!') => Some(true),
                        _ => return Err("unsupported group".into()),
                    }, behind)
                } else {
                    (None, false)
                };
                let saved = (self.icase, self.dotall);
                let alts = self.alts()?;
                (self.icase, self.dotall) = saved;
                if self.peek() != Some(')') {
                    return Err("missing ), unterminated subpattern".into());
                }
                self.i += 1;
                match look {
                    // Python accepts a lookbehind only when every alternative has one fixed width
                    Some(neg) if behind => match alts.iter().map(|a| width(a)).collect::<Option<Vec<_>>>() {
                        Some(w) if w.windows(2).all(|p| p[0] == p[1]) => Item::Look(neg, Some(w.first().copied().unwrap_or(0)), alts),
                        _ => return Err("look-behind requires fixed-width pattern".into()),
                    },
                    Some(neg) => Item::Look(neg, None, alts),
                    None => Item::Group(alts),
                }
            }
            '[' => self.class()?,
            '.' if self.dotall => Item::Class(Box::new(Class { neg: true, ..Class::default() })),
            '.' => Item::Any,
            '^' => Item::Start,
            '$' => Item::End,
            '\\' => match self.escape(false)? {
                Ok(ch) if self.icase => Item::Fold(fold(ch)),
                Ok(ch) => Item::Lit(ch),
                Err(item) => item,
            },
            '*' | '+' | '?' => return Err("nothing to repeat".into()),
            '{' if {
                self.i -= 1;
                let q = self.braces().is_some();
                self.i += 1;
                q
            } =>
            {
                return Err("nothing to repeat".into());
            }
            c if self.icase => Item::Fold(fold(c)),
            c => Item::Lit(c),
        })
    }
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, String> {
        let mut p = Parser { p: pattern.chars().collect(), i: 0, icase: false, dotall: false };
        let alts = p.alts()?;
        if p.i != p.p.len() {
            return Err("unbalanced parenthesis".into());
        }
        Ok(Regex { alts })
    }

    /// Python's `re.search(pattern, text) is not None`.
    pub fn search(&self, text: &str) -> bool {
        let t: Vec<char> = text.chars().collect();
        (0..=t.len()).any(|start| self.alts.iter().any(|a| m(&t, a, start, &mut |_| true)))
    }
}

/// Width of one single-character item at `pos`, or a zero-width assertion's verdict (`Some(0)`).
fn one(t: &[char], it: &Item, pos: usize) -> Option<usize> {
    let c = t.get(pos).copied();
    let ok = match it {
        Item::Lit(x) => c == Some(*x),
        Item::Fold(x) => c.is_some_and(|c| fold(c) == *x),
        Item::Any => c.is_some_and(|c| c != '\n'),
        Item::Class(cls) => c.is_some_and(|c| cls.matches(c)),
        Item::Start | Item::AbsStart => return (pos == 0).then_some(0),
        Item::End => return (pos == t.len() || (pos + 1 == t.len() && t[pos] == '\n')).then_some(0),
        Item::AbsEnd => return (pos == t.len()).then_some(0),
        Item::WordBoundary(want) => {
            let before = pos > 0 && is_word(t[pos - 1]);
            let after = c.is_some_and(is_word);
            return ((before != after) == *want).then_some(0);
        }
        _ => return None,
    };
    ok.then_some(1)
}

fn m(t: &[char], seq: &[Item], pos: usize, k: &mut dyn FnMut(usize) -> bool) -> bool {
    let Some((first, rest)) = seq.split_first() else { return k(pos) };
    match first {
        Item::Group(alts) => alts.iter().any(|a| m(t, a, pos, &mut |p| m(t, rest, p, k))),
        Item::Look(neg, behind, alts) => {
            let found = match *behind {
                Some(w) => pos >= w && alts.iter().any(|a| m(t, a, pos - w, &mut |p| p == pos)),
                None => alts.iter().any(|a| m(t, a, pos, &mut |_| true)),
            };
            found != *neg && m(t, rest, pos, k)
        }
        Item::Rep(inner, lo, hi, greedy) if matches!(**inner, Item::Lit(_) | Item::Fold(_) | Item::Any | Item::Class(_)) => {
            // One character per repetition: count the run once, then try lengths without recursion.
            let mut n = 0;
            while n < *hi && one(t, inner, pos + n).is_some() {
                n += 1;
            }
            if n < *lo {
                return false;
            }
            if *greedy { (*lo..=n).rev().any(|j| m(t, rest, pos + j, k)) } else { (*lo..=n).any(|j| m(t, rest, pos + j, k)) }
        }
        Item::Rep(inner, lo, hi, greedy) => rep(t, inner, *lo, *hi, *greedy, 0, pos, &mut |p| m(t, rest, p, k)),
        single => match one(t, single, pos) {
            Some(w) => m(t, rest, pos + w, k),
            None => false,
        },
    }
}

/// The fixed number of characters a sequence matches, when it has one.
fn width(seq: &[Item]) -> Option<usize> {
    seq.iter().try_fold(0usize, |n, it| {
        let w = match it {
            Item::Lit(_) | Item::Fold(_) | Item::Any | Item::Class(_) => 1,
            Item::Group(alts) => {
                let w: Vec<usize> = alts.iter().map(|a| width(a)).collect::<Option<_>>()?;
                w.windows(2).all(|p| p[0] == p[1]).then(|| w.first().copied().unwrap_or(0))?
            }
            Item::Rep(inner, lo, hi, _) if lo == hi => width(std::slice::from_ref(&**inner))?.checked_mul(*lo)?,
            Item::Rep(..) => return None,
            _ => 0,
        };
        n.checked_add(w)
    })
}

#[allow(clippy::too_many_arguments)]
fn rep(t: &[char], it: &Item, lo: usize, hi: usize, greedy: bool, n: usize, pos: usize, k: &mut dyn FnMut(usize) -> bool) -> bool {
    let one_more = |k: &mut dyn FnMut(usize) -> bool| {
        n < hi && m(t, std::slice::from_ref(it), pos, &mut |p| (p != pos || n < lo) && rep(t, it, lo, hi, greedy, n + 1, p, k))
    };
    // greedy: one more repetition first; lazy: the rest of the pattern first
    if !greedy && n >= lo && k(pos) {
        return true;
    }
    one_more(k) || (greedy && n >= lo && k(pos))
}

#[cfg(test)]
mod tests {
    use super::Regex;

    fn s(p: &str, t: &str) -> bool {
        Regex::new(p).unwrap().search(t)
    }

    #[test]
    fn inline_flags_as_regex_module() {
        // answers of the `regex` module under cfn-lint 1.61.0's venv (an isolated user)
        for (p, t, want) in [
            ("^(?i)(icmp|1)$", "ICMP", true),
            ("^(?i)(icmp|1)$", "tcp", false),
            ("^(?!(?i)aws)[A-Za-z0-9]{2,64}::", "AwS::", false),
            ("x(?i)Y", "XY", false),
            ("[a-c](?i)", "B", false),
            ("(?i)k", "\u{212a}", true),
            ("(?i)s", "\u{17f}", true),
            ("(?i)[A-Z]", "\u{212a}", true),
            ("(?s).+", "\n", true),
            ("(?i)[^a]", "A", false),
            ("(?i)\u{e9}", "\u{c9}", true),
            ("(?si)a.", "A\n", true),
            ("(?:(?i)a)b", "aB", false),
            ("(?:(?i)a)b", "Ab", true),
            ("a|(?i)b", "A", false),
            ("(?i)a|b", "B", true),
            ("(?i)ss", "\u{df}", false),
            ("(?i)[k]", "\u{212a}", true),
        ] {
            assert_eq!(s(p, t), want, "{p} on {t:?}");
        }
        assert!(Regex::new("(?x)a b").is_err(), "other flags stay unsupported");
    }

    #[test]
    fn unicode_properties_as_regex_module() {
        // Cognito `UserPoolTags` keys: `^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$` (pc-205 lo/000583)
        let tags = r"^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$";
        assert!(s(tags, "Key2") && s(tags, "Tên khoá 1") && s(tags, "数据") && !s(tags, "a!b") && !s(tags, "a\u{0301}"));
        assert!(s(r"^\P{L}+$", "12 3") && !s(r"^\P{L}+$", "a") && s(r"^\pN$", "٣"));
        assert!(Regex::new(r"\p{Greek}").is_err());
    }

    #[test]
    fn python_semantics() {
        assert!(s("^[a-zA-Z0-9]+$", "Abc9"));
        assert!(s("^[a-zA-Z0-9]+$", "Abc9\n"), "`$` matches before a final newline, as in Python");
        assert!(!s("^[a-zA-Z0-9]+$", "Bad.Name"));
        assert!(s("^[a-zA-Z0-9.-]+$", "us-east-1"));
        assert!(s(".*", ""));
        assert!(!s("^.*{{(resolve:.+)}}.*$", "a\n{{resolve:x}}"), "`.` does not cross a newline");
        assert!(s("^.*{{(resolve:.+)}}.*$", "pre {{resolve:ssm:x}} post"));
        assert!(!s("^.*{{(resolve:.+)}}.*$", "{{resolve:}}"));
        assert!(s(r"\{\{\s+resolve\s*:\s*(?:ssm|ssm-secure|secretsmanager)\s*:", "x {{ resolve:ssm:a}}"));
        assert!(s("^(?!aws:)[a-z]{1,3}$", "abc") && !s("^(?!aws:)[a-z]{1,3}$", "aws:") && !s("^[a-z]{1,3}$", "abcd"));
        assert!(s("^a|b$", "xb") && s("^(ab)+?c", "ababc") && s(r"\bword\b", "a word."));
        assert!(Regex::new("a{,2}b").unwrap().search("aab") && s("a{x}", "a{x}"));
        assert!(s(r"^[a-z.]+(?<!\.git)$", "repo") && !s(r"^[a-z.]+(?<!\.git)$", "repo.git") && !s(r"^[a-z.]+(?<!\.git)$", ""));
        assert!(s("(?<=ab|cd)x", "cdx") && !s("(?<=ab|cd)x", "x") && s("(?<!a)b", "b") && Regex::new("(?<=a|bc)x").is_err() && Regex::new("(?<=a*)x").is_err());
        assert!(Regex::new("(?P<n>a)").is_err() && Regex::new("*a").is_err() && Regex::new(r"(a)\1").is_err());
    }
}
