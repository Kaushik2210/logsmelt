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
mod cef;
mod cloudtrail;
mod combined;
mod error;
mod event;
mod framing;
mod header;
mod json;
mod leef;
mod line;
mod reader;
mod rfc5424;
mod scan;
mod sink;
mod time;
mod value;
mod wrapped;

use time::Stamp;

pub use cloudtrail::{Identity, Source, Trail};
pub use combined::{Http, Url};
pub use error::{ParseError, Reason};
pub use event::{Class, Endpoint, Event, OCSF_VERSION, Status, User, Warnings};
pub use json::JsonSink;
pub use line::Line;
pub use reader::{Limits, RawBatch, RawLine, Reader, Stop};
pub use rfc5424::StructuredData;
pub use sink::{Key, Sink};
pub use time::{EventTime, Inferred, Zone};
pub use value::{Number, Token, Value};
pub use wrapped::Wrapped;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    AuthLog,
    Syslog3164,
    Syslog5424,
    /// Combined and Common Log Format of nginx and Apache httpd.
    Combined,
    /// ArcSight Common Event Format, with or without a syslog header.
    Cef,
    /// IBM Log Event Extended Format, with or without a syslog header.
    Leef,
    /// Records of AWS CloudTrail, which are JSON objects.
    CloudTrail,
}

impl Format {
    pub const ALL: [Format; 7] = [
        Format::AuthLog,
        Format::Syslog3164,
        Format::Syslog5424,
        Format::Combined,
        Format::Cef,
        Format::Leef,
        Format::CloudTrail,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Format::AuthLog => "authlog",
            Format::Syslog3164 => "syslog3164",
            Format::Syslog5424 => "syslog5424",
            Format::Combined => "combined",
            Format::Cef => "cef",
            Format::Leef => "leef",
            Format::CloudTrail => "cloudtrail",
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
    /// The format was detected from other lines, so a line that does not fit it is
    /// checked for the other formats before it counts as an error.
    pub mixed: bool,
    /// Year for timestamps that do not carry one.
    pub year: Option<i16>,
    /// Zone for timestamps that do not carry one.
    pub zone: Zone,
    /// Newest moment the log can describe, in epoch milliseconds. Used to infer
    /// a missing year: the file's modification time, or now.
    pub reference_ms: i64,
    /// Most key-value fields one line may hold.
    pub max_fields: usize,
    /// Most objects and lists inside each other, for JSON.
    pub max_depth: usize,
}

impl Options {
    pub fn new(reference_ms: i64) -> Self {
        let Limits { max_fields, max_depth, .. } = Limits::default();
        Self { format: None, mixed: false, year: None, zone: Zone::AssumedUtc, reference_ms, max_fields, max_depth }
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
    let text = line.text();
    if cloudtrail::starts(text) {
        return cloudtrail::recognises(text).then_some(Format::CloudTrail);
    }
    if let Some(format) = wrapped_format(text) {
        return Some(format);
    }
    if let Some(header) = header::parse(text) {
        return if authlog::recognises(&header) {
            Some(Format::AuthLog)
        } else {
            header.is_clearly_rfc3164().then_some(Format::Syslog3164)
        };
    }
    if is_rfc5424(text) {
        return Some(Format::Syslog5424);
    }
    combined::parse(text).is_ok_and(|access| access.is_clear()).then_some(Format::Combined)
}

/// The format of a complete CEF or LEEF event, alone or as the message of a syslog line.
fn wrapped_format(text: &str) -> Option<Format> {
    // Most lines hold neither, and this is quick to see. Both start with it.
    if !text.contains("EF:") {
        return None;
    }
    let complete =
        |message| wrapped::starts(message).filter(|format| wrapped::failure(*format, message, usize::MAX).is_none());
    complete(text)
        .or_else(|| complete(rfc5424::parse(text, usize::MAX).ok()?.header.message))
        .or_else(|| complete(header::parse(text).or_else(|| header::content_only(text))?.message))
}

/// The header is enough: the structured data may be cut off (RFC 5424 section 6.1).
fn is_rfc5424(text: &str) -> bool {
    rfc5424::parse(text, usize::MAX).is_ok()
}

/// True if the line has the outer structure of `format`, whatever its message.
pub fn has_structure(line: &Line<'_>, format: Format) -> bool {
    match format {
        Format::AuthLog => header::parse(line.text()).is_some(),
        Format::Syslog3164 => header::parse(line.text()).is_some_and(|header| header.could_be_rfc3164()),
        Format::Syslog5424 => is_rfc5424(line.text()),
        Format::Combined => combined::parse(line.text()).is_ok(),
        Format::Cef | Format::Leef => wrapped_format(line.text()) == Some(format),
        Format::CloudTrail => cloudtrail::recognises(line.text()),
    }
}

/// Parses one line. Never panics; anything unreadable becomes an error value.
pub fn parse_line<'a>(line: &'a Line<'a>, options: &Options) -> Outcome<'a> {
    let text = line.text();
    if text.is_empty() {
        return Outcome::Error(ParseError::new(Reason::EmptyLine));
    }
    // JSON does not allow a line ending inside a string, so none can hide in one.
    let may_be_json = matches!(options.format, None | Some(Format::CloudTrail)) && cloudtrail::starts(text);
    if text.contains('\n') && !may_be_json {
        return Outcome::Error(ParseError::new(Reason::EmbeddedNewline));
    }
    let detected = |failure| match detect(line) {
        Some(format) => parse_as(format, line, options),
        None => Err(failure),
    };
    let result = match options.format {
        None => detected(Reason::UnknownFormat),
        Some(format) => match parse_as(format, line, options) {
            Err(reason) if options.mixed => detected(reason),
            result => result,
        },
    };
    match result {
        Ok(event) => Outcome::Event(event),
        Err(reason) => Outcome::Error(ParseError::new(reason)),
    }
}

fn parse_as<'a>(format: Format, line: &'a Line<'a>, options: &Options) -> Result<Event<'a>, Reason> {
    let text = line.text();
    match format {
        Format::AuthLog | Format::Syslog3164 => {
            let failure = match header::parse(text) {
                None => header::failure(text),
                Some(header) => match read_message(line, &header, options) {
                    Err(Reason::BadTimestamp) => Reason::BadTimestamp,
                    result => return result,
                },
            };
            if format == Format::Syslog3164
                && let Some(header) = header::content_only(text)
                && !is_rfc5424(text)
            {
                return read_message(line, &header, options);
            }
            Err(failure)
        }
        Format::Syslog5424 => {
            let message = rfc5424::parse(text, options.max_fields)?;
            let mut event = read_message(line, &message.header, options)?;
            // Section 7.1.1: 0 means the sender does not know its own zone.
            event.time.inferred.timezone |= message.data.get("timeQuality", "tzKnown") == Some("0")
                && event.time.original == message.header.stamp.as_ref().map(Stamp::original);
            event.extra.extend(message.procid.map(|value| ("procid", value)));
            event.extra.extend(message.msgid.map(|value| ("msgid", value)));
            event.structured_data = message.data;
            event.log_version = event.log_version.or(Some("1"));
            event.warnings.nonstandard_header = message.nonstandard;
            event.warnings.malformed_structured_data = message.malformed_data;
            Ok(event)
        }
        Format::Combined => {
            let access = combined::parse(text)?;
            let time = access.time(options).ok_or(Reason::BadTimestamp)?;
            Ok(access.event(line, time))
        }
        Format::CloudTrail => cloudtrail::parse(text, line, options),
        Format::Cef | Format::Leef => {
            let prefix = if format == Format::Cef { "CEF:" } else { "LEEF:" };
            if text.starts_with(prefix) {
                return wrapped::parse(format, text, line, &header::Header::default(), options);
            }
            let syslog = if is_rfc5424(text) { Format::Syslog5424 } else { Format::Syslog3164 };
            let event = parse_as(syslog, line, options)?;
            if event.wrapped.as_ref().is_some_and(|wrapped| wrapped.format == format.name()) {
                return Ok(event);
            }
            // Read it again to say what is wrong with it.
            Err(wrapped::failure(format, event.message, options.max_fields).unwrap_or(Reason::MissingHeader))
        }
    }
}

/// Hands the message of a syslog line to the parser that knows it.
fn read_message<'a>(line: &'a Line<'a>, header: &header::Header<'a>, options: &Options) -> Result<Event<'a>, Reason> {
    let wrapper = wrapped::starts(header.message);
    if let Some(format) = wrapper {
        match wrapped::parse(format, header.message, line, header, options) {
            Err(Reason::TooManyFields) => return Err(Reason::TooManyFields),
            Err(_) => {}
            event => return event,
        }
    }
    let mut event = authlog::parse(line, header, header.time(options).ok_or(Reason::BadTimestamp)?);
    event.warnings.malformed_cef = wrapper == Some(Format::Cef);
    event.warnings.malformed_leef = wrapper == Some(Format::Leef);
    Ok(event)
}
