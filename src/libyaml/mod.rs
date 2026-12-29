//! A copy of libyaml-safer 0.3.0 (MIT, Simon Ask Ulsnes; LICENSE-MIT beside this file), the Rust port of libyaml
//! that cfnrs parses YAML with, kept in the crate so a fix ships to every install, crates.io included. Only the
//! parser half is kept (no emitter, no document API). Changes from 0.3.0, each marked "cfnrs:" where it is made:
//! - `Scanner::read_line_break` at the end of the input does nothing, as libyaml's `READ_LINE` does on the final
//!   NUL; 0.3.0 panicked there, so a block scalar (`>` or `|`) on the last line of a file with no line break after it
//!   aborted the whole run.
//! - A `\` that ends the input inside a double-quoted scalar reads that NUL too ("found unknown escape character");
//!   0.3.0 panicked on it.
//! - A tag followed by `,` inside a flow collection (`[!Ref, b]`) goes on, as in libyaml 0.2.5; 0.3.0 panicked.
#![allow(clippy::all, clippy::pedantic, dead_code, unused_imports, unreachable_pub)]
#![deny(unsafe_code)]




#[macro_use]
mod macros;

mod error;
mod event;
mod parser;
mod reader;
mod scanner;
mod token;

pub use crate::libyaml::error::*;
pub use crate::libyaml::event::*;
pub use crate::libyaml::parser::*;
pub use crate::libyaml::scanner::*;
pub use crate::libyaml::token::*;

pub(crate) const INPUT_RAW_BUFFER_SIZE: usize = 16384;
pub(crate) const INPUT_BUFFER_SIZE: usize = INPUT_RAW_BUFFER_SIZE;
pub(crate) const OUTPUT_BUFFER_SIZE: usize = 16384;

/// The tag `!!null` with the only possible value: `null`.
pub const NULL_TAG: &str = "tag:yaml.org,2002:null";
/// The tag `!!bool` with the values: `true` and `false`.
pub const BOOL_TAG: &str = "tag:yaml.org,2002:bool";
/// The tag `!!str` for string values.
pub const STR_TAG: &str = "tag:yaml.org,2002:str";
/// The tag `!!int` for integer values.
pub const INT_TAG: &str = "tag:yaml.org,2002:int";
/// The tag `!!float` for float values.
pub const FLOAT_TAG: &str = "tag:yaml.org,2002:float";
/// The tag `!!timestamp` for date and time values.
pub const TIMESTAMP_TAG: &str = "tag:yaml.org,2002:timestamp";

/// The tag `!!seq` is used to denote sequences.
pub const SEQ_TAG: &str = "tag:yaml.org,2002:seq";
/// The tag `!!map` is used to denote mapping.
pub const MAP_TAG: &str = "tag:yaml.org,2002:map";

/// The default scalar tag is `!!str`.
pub const DEFAULT_SCALAR_TAG: &str = STR_TAG;
/// The default sequence tag is `!!seq`.
pub const DEFAULT_SEQUENCE_TAG: &str = SEQ_TAG;
/// The default mapping tag is `!!map`.
pub const DEFAULT_MAPPING_TAG: &str = MAP_TAG;

/// The version directive data.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct VersionDirective {
    /// The major version number.
    pub major: i32,
    /// The minor version number.
    pub minor: i32,
}

/// The tag directive data.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct TagDirective {
    /// The tag handle.
    pub handle: String,
    /// The tag prefix.
    pub prefix: String,
}

/// The stream encoding.
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum Encoding {
    /// Let the parser choose the encoding.
    #[default]
    Any = 0,
    /// The default UTF-8 encoding.
    Utf8 = 1,
    /// The UTF-16-LE encoding with BOM.
    Utf16Le = 2,
    /// The UTF-16-BE encoding with BOM.
    Utf16Be = 3,
}

/// Line break type.
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum Break {
    /// Let the parser choose the break type.
    #[default]
    Any = 0,
    /// Use CR for line breaks (Mac style).
    Cr = 1,
    /// Use LN for line breaks (Unix style).
    Ln = 2,
    /// Use CR LN for line breaks (DOS style).
    CrLn = 3,
}

/// Scalar styles.
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum ScalarStyle {
    /// Let the emitter choose the style.
    #[default]
    Any = 0,
    /// The plain scalar style.
    Plain = 1,
    /// The single-quoted scalar style.
    SingleQuoted = 2,
    /// The double-quoted scalar style.
    DoubleQuoted = 3,
    /// The literal scalar style.
    Literal = 4,
    /// The folded scalar style.
    Folded = 5,
}

/// Sequence styles.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum SequenceStyle {
    /// Let the emitter choose the style.
    Any = 0,
    /// The block sequence style.
    Block = 1,
    /// The flow sequence style.
    Flow = 2,
}

/// Mapping styles.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum MappingStyle {
    /// Let the emitter choose the style.
    Any = 0,
    /// The block mapping style.
    Block = 1,
    /// The flow mapping style.
    Flow = 2,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(text: &str) -> std::result::Result<Vec<EventData>, String> {
        let mut input = text.as_bytes();
        let mut parser = Parser::new();
        parser.set_input_string(&mut input);
        let mut out = Vec::new();
        for e in &mut parser {
            out.push(e.map_err(|e| e.to_string())?.data);
        }
        Ok(out)
    }

    fn scalar(text: &str) -> String {
        events(text).unwrap().into_iter().filter_map(|e| if let EventData::Scalar { value, .. } = e { Some(value) } else { None }).last().unwrap()
    }

    /// The three places 0.3.0 panicked on, each answered as libyaml 0.2.5 (PyYAML) does.
    #[test]
    fn the_end_of_the_input_and_a_flow_tag_do_not_panic() {
        assert_eq!(scalar("a: >-\n  x\n\n  y"), "x\ny");
        assert_eq!(scalar("a: |\n  x\n\n  y"), "x\n\ny");
        assert_eq!(scalar("a: |+\n  x"), "x");
        assert!(events("a: \"x\\").unwrap_err().contains("found unknown escape character"));
        assert!(events("a: [!Ref, b]").is_ok());
    }
}
