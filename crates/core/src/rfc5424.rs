//! RFC 5424 lines. Section numbers refer to it.
use crate::error::Reason;
use crate::header::{Header, priority};
use crate::scan::is_number;
use crate::sink::{Key, Sink};
use crate::time::Stamp;
use crate::wrapped;
use std::borrow::Cow;

pub struct Message<'a> {
    pub header: Header<'a>,
    /// PROCID when it is not a number; a number goes to `header.pid`.
    pub procid: Option<&'a str>,
    pub msgid: Option<&'a str>,
    pub data: StructuredData<'a>,
    /// The structured data could not be read, so `header.message` starts with it.
    pub malformed_data: bool,
    /// Breaks a rule of the RFC, but what it means is clear.
    pub nonstandard: bool,
}

pub fn parse(text: &str, max_fields: usize) -> Result<Message<'_>, Reason> {
    let Some((Some(priority), rest)) = priority(text) else {
        return Err(Reason::MissingHeader);
    };
    let (version, rest) = rest.split_once(' ').ok_or(Reason::MissingHeader)?;
    if version != "1" {
        // VERSION is NONZERO-DIGIT 0*2DIGIT.
        let is_version = is_number(version) && version.len() <= 3 && !version.starts_with('0');
        return Err(if is_version { Reason::UnsupportedVersion } else { Reason::MissingHeader });
    }
    let mut nonstandard = false;
    // Section 6 gives each field's longest length.
    let (time, rest) = field(rest, usize::MAX, &mut nonstandard)?;
    let (host, rest) = field(rest, 255, &mut nonstandard)?;
    // IBM's guide for LEEF leaves out everything between the host and the message.
    let is_short = wrapped::starts(rest).is_some();
    nonstandard |= is_short;
    let (program, process, msgid, rest) =
        if is_short { (None, None, None, rest) } else { sender(rest, &mut nonstandard)? };
    let stamp = match time {
        None => None,
        Some(time) => match Stamp::take(time) {
            Some((stamp, "")) if stamp.has_zone() => Some(stamp),
            _ => return Err(Reason::BadTimestamp),
        },
    };
    nonstandard |= stamp.as_ref().is_some_and(|stamp| !stamp.is_rfc5424());

    let (data, message, malformed_data) = match StructuredData::take(rest, max_fields) {
        _ if is_short => (StructuredData::default(), rest, false),
        Ok((data, message)) => (data, message, false),
        Err(Bad::TooManyFields) => return Err(Reason::TooManyFields),
        Err(Bad::Malformed) => (StructuredData::default(), rest, true),
    };
    nonstandard |= data.nonstandard;
    let pid = process.filter(|process| is_number(process));
    Ok(Message {
        header: Header {
            priority: Some(priority),
            stamp,
            host,
            program,
            pid,
            // The byte order mark only says that the message is UTF-8 (section 6.4).
            message: message.strip_prefix('\u{feff}').unwrap_or(message),
        },
        procid: process.filter(|_| pid.is_none()),
        msgid,
        data,
        malformed_data,
        nonstandard,
    })
}

type Text<'a> = Option<&'a str>;

/// APP-NAME, PROCID, MSGID and what follows them, which may not be empty.
fn sender<'a>(rest: &'a str, nonstandard: &mut bool) -> Result<(Text<'a>, Text<'a>, Text<'a>, &'a str), Reason> {
    let (program, rest) = field(rest, 48, nonstandard)?;
    let (process, rest) = field(rest, 128, nonstandard)?;
    let (msgid, rest) = field(rest, 32, nonstandard)?;
    if rest.is_empty() { Err(Reason::MissingHeader) } else { Ok((program, process, msgid, rest)) }
}

/// One header field and the space after it. "-" means there is no value.
fn field<'a>(text: &'a str, max: usize, nonstandard: &mut bool) -> Result<(Option<&'a str>, &'a str), Reason> {
    let (value, rest) = text.split_once(' ').ok_or(Reason::MissingHeader)?;
    if value.is_empty() {
        return Err(Reason::MissingHeader);
    }
    *nonstandard |= !is_name(value, max);
    Ok(((value != "-").then_some(value), rest))
}

/// 1 to `max` characters of PRINTUSASCII.
fn is_name(text: &str, max: usize) -> bool {
    text.len() <= max && text.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Debug, Clone)]
struct Param<'a> {
    element: &'a str,
    /// Which element of the line this belongs to, to notice a repeated SD-ID.
    position: usize,
    /// None marks an element without parameters.
    name: Option<&'a str>,
    value: Cow<'a, str>,
}

/// Sorted by element and name, so that repeats are neighbours and grouping them
/// takes one pass, however many an attacker sends.
#[derive(Debug, Clone, Default)]
pub struct StructuredData<'a> {
    params: Vec<Param<'a>>,
    nonstandard: bool,
}

enum Bad {
    Malformed,
    TooManyFields,
}

impl<'a> StructuredData<'a> {
    /// Returns the data and the message after it.
    fn take(text: &'a str, max_fields: usize) -> Result<(Self, &'a str), Bad> {
        let mut data = Self::default();
        let mut rest = match text.strip_prefix('-') {
            Some(rest) => rest,
            None if text.starts_with('[') => text,
            None => return Err(Bad::Malformed),
        };
        let mut position = 0_usize;
        while let Some(body) = rest.strip_prefix('[').filter(|_| !text.starts_with('-')) {
            let (element, mut tail) = data.name(body)?;
            position = position.saturating_add(1);
            let before = data.params.len();
            rest = loop {
                if let Some(after) = tail.strip_prefix(']') {
                    break after;
                }
                let (name, after) = data.name(tail.strip_prefix(' ').ok_or(Bad::Malformed)?)?;
                let (value, after) = data.value(after.strip_prefix("=\"").ok_or(Bad::Malformed)?)?;
                data.push(Param { element, position, name: Some(name), value }, max_fields)?;
                tail = after;
            };
            if data.params.len() == before {
                data.push(Param { element, position, name: None, value: Cow::Borrowed("") }, max_fields)?;
            }
        }
        let message = if rest.is_empty() { rest } else { rest.strip_prefix(' ').ok_or(Bad::Malformed)? };
        // Stable, so repeated values stay in the order they were written.
        data.params.sort_by(|a, b| (a.element, a.name).cmp(&(b.element, b.name)));
        // Section 6.3.2: an SD-ID must not occur twice.
        data.nonstandard |= data
            .params
            .iter()
            .zip(data.params.iter().skip(1))
            .any(|(a, b)| a.element == b.element && a.position != b.position);
        Ok((data, message))
    }

    fn push(&mut self, param: Param<'a>, max_fields: usize) -> Result<(), Bad> {
        if self.params.len() >= max_fields {
            return Err(Bad::TooManyFields);
        }
        self.params.push(param);
        Ok(())
    }

    /// SD-NAME: up to 32 characters without `=`, space, `]` and `"`.
    fn name(&mut self, text: &'a str) -> Result<(&'a str, &'a str), Bad> {
        let end = text.find(['=', ' ', ']', '"']).filter(|end| *end > 0).ok_or(Bad::Malformed)?;
        let (name, rest) = text.split_at_checked(end).ok_or(Bad::Malformed)?;
        self.nonstandard |= !is_name(name, 32);
        Ok((name, rest))
    }

    /// PARAM-VALUE up to its closing quote (section 6.3.3).
    fn value(&mut self, text: &'a str) -> Result<(Cow<'a, str>, &'a str), Bad> {
        let mut escaped = false;
        let mut bytes = text.bytes().enumerate().peekable();
        while let Some((at, byte)) = bytes.next() {
            match byte {
                b'"' => {
                    let (value, rest) = text.split_at_checked(at).ok_or(Bad::Malformed)?;
                    let value = if escaped { Cow::Owned(unescape(value)) } else { Cow::Borrowed(value) };
                    return Ok((value, rest.strip_prefix('"').ok_or(Bad::Malformed)?));
                }
                b'\\' => {
                    escaped |= bytes.next_if(|(_, next)| is_escapable(*next)).is_some();
                }
                // Must be escaped, but the quotes still show where the value ends.
                b']' => self.nonstandard = true,
                _ => {}
            }
        }
        Err(Bad::Malformed)
    }

    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    /// Value of the first parameter with this name.
    pub fn get(&self, element: &str, name: &str) -> Option<&str> {
        self.params.iter().find(|p| p.element == element && p.name == Some(name)).map(|p| p.value.as_ref())
    }

    /// `{"id": {"name": "value", "repeated": ["a", "b"]}}`
    pub fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        for element in self.params.chunk_by(|a, b| a.element == b.element) {
            let Some(first) = element.first() else { continue };
            sink.begin(Key::FromLog(first.element))?;
            for same in element.chunk_by(|a, b| a.name == b.name) {
                match same {
                    [Param { name: Some(name), value, .. }] => sink.text(Key::FromLog(name), value)?,
                    [Param { name: Some(name), .. }, ..] => {
                        sink.list(Key::FromLog(name), &mut same.iter().map(|p| p.value.as_ref()))?;
                    }
                    _ => {}
                }
            }
            sink.end()?;
        }
        Ok(())
    }
}

fn is_escapable(byte: u8) -> bool {
    matches!(byte, b'"' | b'\\' | b']')
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let next = if c == '\\' { chars.next_if(|next| matches!(next, '"' | '\\' | ']')) } else { None };
        out.push(next.unwrap_or(c));
    }
    out
}
