//! Security log parsers that produce OCSF 1.10.0 events.
//!
//! Every parser borrows from the input line and works by scanning bytes. There
//! are no regular expressions, so no input can cause backtracking.
#![forbid(unsafe_code)]
// Log lines come from attackers, so nothing in here may panic on them.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]

mod authlog;
mod error;
mod event;
mod header;
mod json;
mod line;
mod reader;
mod scan;
mod sink;
mod time;

pub use error::{ParseError, Reason};
pub use event::{Class, Endpoint, Event, OCSF_VERSION, Status, User, Warnings};
pub use json::JsonSink;
pub use line::Line;
pub use reader::{Limits, RawBatch, RawLine, Reader, Stop};
pub use sink::Sink;
pub use time::{EventTime, Inferred, Zone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    AuthLog,
}

impl Format {
    pub const ALL: [Format; 1] = [Format::AuthLog];

    pub fn name(self) -> &'static str {
        match self {
            Format::AuthLog => "authlog",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.name() == name)
    }
}

/// How to read a line. `format: None` means detect it.
#[derive(Debug, Clone)]
pub struct Options {
    pub format: Option<Format>,
    /// Year for timestamps that do not carry one.
    pub year: Option<i16>,
    /// Zone for timestamps that do not carry one.
    pub zone: Zone,
    /// Newest moment the log can describe, in epoch milliseconds. Used to infer
    /// a missing year: the file's modification time, or now.
    pub reference_ms: i64,
}

impl Options {
    pub fn new(reference_ms: i64) -> Self {
        Self { format: None, year: None, zone: Zone::AssumedUtc, reference_ms }
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // short-lived, lives on the stack
pub enum Outcome<'a> {
    Event(Event<'a>),
    Error(ParseError),
}

/// Returns the format only when the line's structure identifies it.
pub fn detect(line: &Line<'_>) -> Option<Format> {
    let header = header::parse(line.text())?;
    authlog::recognises(&header).then_some(Format::AuthLog)
}

/// True if the line has the outer structure of `format`, whatever its message.
pub fn has_structure(line: &Line<'_>, format: Format) -> bool {
    match format {
        Format::AuthLog => header::parse(line.text()).is_some(),
    }
}

/// Parses one line. Never panics; anything unreadable becomes an error value.
pub fn parse_line<'a>(line: &'a Line<'a>, options: &Options) -> Outcome<'a> {
    let text = line.text();
    if text.is_empty() {
        return Outcome::Error(ParseError::new(Reason::EmptyLine));
    }
    if text.contains('\n') {
        return Outcome::Error(ParseError::new(Reason::EmbeddedNewline));
    }
    let Some(header) = header::parse(text) else {
        return Outcome::Error(ParseError::new(match options.format {
            None => Reason::UnknownFormat,
            Some(Format::AuthLog) => header::failure(text),
        }));
    };
    if options.format.is_none() && !authlog::recognises(&header) {
        return Outcome::Error(ParseError::new(Reason::UnknownFormat));
    }
    let Some(time) = header.stamp.resolve(options) else {
        return Outcome::Error(ParseError::new(Reason::BadTimestamp));
    };
    Outcome::Event(authlog::parse(line, &header, time))
}
