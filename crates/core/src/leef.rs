//! IBM Log Event Extended Format, versions 1.0 and 2.0.
//!
//! The format has no escapes. A separator inside a value cannot be told from a real
//! one, so where that shows, the event is flagged as `unclear_separator`.
use crate::event::Event;
use crate::header::Header;
use crate::line::Line;
use crate::scan::is_number;
use crate::time::{EventTime, Stamp};
use crate::wrapped::{self, EndKeys, Fields, Wrapped};
use crate::{Options, Reason};
use std::borrow::Cow;

/// What rsyslog makes of a tab, unless `parser.escapeControlCharacterTab` is off.
const ESCAPED_TAB: &str = "#011";

pub struct Leef<'a> {
    version: &'a str,
    wrapped: Wrapped<'a>,
    unclear_separator: bool,
}

/// `LEEF:Version|Vendor|Product|Version|EventID|[Delimiter|][Attributes]`
pub fn parse(text: &str, max_fields: usize) -> Result<Leef<'_>, Reason> {
    let rest = text.strip_prefix("LEEF:").ok_or(Reason::MissingHeader)?;
    let (version, rest) = header_field(rest)?;
    if !matches!(version, "1.0" | "2.0") {
        let is_version = version.split_once('.').is_some_and(|(major, minor)| is_number(major) && is_number(minor));
        return Err(if is_version { Reason::UnsupportedVersion } else { Reason::MissingHeader });
    }
    let (vendor, rest) = header_field(rest)?;
    let (product, rest) = header_field(rest)?;
    let (product_version, rest) = header_field(rest)?;
    let (event_id, rest) = header_field(rest)?;
    let (delimiter, text) = if version == "2.0" { delimiter(rest) } else { ('\t', rest) };
    let mut leef = Leef {
        version,
        wrapped: Wrapped {
            format: "leef",
            fields_name: "attributes",
            vendor: Cow::Borrowed(vendor),
            product: Cow::Borrowed(product),
            product_version: Cow::Borrowed(product_version),
            event_id: Cow::Borrowed(event_id),
            name: Cow::Borrowed(event_id),
            ..Wrapped::default()
        },
        unclear_separator: false,
    };
    if delimiter == '\t' && !text.contains('\t') && text.contains(ESCAPED_TAB) {
        leef.read_attributes(text, text.split(ESCAPED_TAB), ESCAPED_TAB.len(), max_fields)?;
        leef.unclear_separator = true;
    } else {
        leef.read_attributes(text, text.split(delimiter), delimiter.len_utf8(), max_fields)?;
    }
    Ok(leef)
}

fn header_field(text: &str) -> Result<(&str, &str), Reason> {
    text.split_once('|').ok_or(Reason::MissingFields)
}

/// The separator that a LEEF 2.0 header names, and the attributes after it. It is a
/// character, or `x` or `0x` with 1 to 4 hex digits. Without one, it is a tab.
fn delimiter(text: &str) -> (char, &str) {
    let mut chars = text.chars();
    // First, because the character can be the pipe itself.
    if let Some(character) = chars.next()
        && let Some(rest) = chars.as_str().strip_prefix('|')
    {
        return (character, rest);
    }
    let Some((field, rest)) = text.split_once('|') else {
        return ('\t', text);
    };
    let hex = field.strip_prefix("0x").or_else(|| field.strip_prefix('x')).filter(|hex| (1..=4).contains(&hex.len()));
    let code = hex.filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    match code.and_then(|hex| u32::from_str_radix(hex, 16).ok()).and_then(char::from_u32) {
        Some(character) => (character, rest),
        None if field.is_empty() => ('\t', rest),
        None => ('\t', text),
    }
}

impl<'a> Leef<'a> {
    /// `pieces` are the parts of `text` between separators of `width` bytes.
    fn read_attributes(
        &mut self,
        text: &'a str,
        pieces: impl Iterator<Item = &'a str>,
        width: usize,
        max_fields: usize,
    ) -> Result<(), Reason> {
        // Key, and where its value starts and ends.
        let mut spans: Vec<(&str, usize, usize)> = Vec::new();
        let mut lead = None;
        let mut start = 0_usize;
        for piece in pieces {
            let end = start.saturating_add(piece.len());
            let attribute = piece.split_once('=').map(|(key, value)| (key.trim_matches(' '), value));
            if let Some((key, value)) = attribute.filter(|(key, _)| !key.is_empty()) {
                if spans.len() >= max_fields {
                    return Err(Reason::TooManyFields);
                }
                spans.push((key, end.saturating_sub(value.len()), end));
            } else if !piece.is_empty() {
                // Not an attribute, so the separator before it was part of the value.
                self.unclear_separator = true;
                match spans.last_mut() {
                    Some((_, _, value_end)) => *value_end = end,
                    None => lead = Some((lead.map_or(start, |(lead_start, _)| lead_start), end)),
                }
            }
            start = end.saturating_add(width);
        }
        let slice = |start, end| text.get(start..end).unwrap_or_default();
        self.wrapped.lead = lead.map_or("", |(start, end)| slice(start, end));
        // Separated by something else, for example spaces.
        if let [(_, start, end)] = spans.as_slice() {
            self.unclear_separator |= holds_attribute(slice(*start, *end));
        }
        let pairs = spans.into_iter().map(|(key, start, end)| (key, Cow::Borrowed(slice(start, end))));
        self.wrapped.fields = Fields::new(pairs);
        Ok(())
    }

    /// `header` is the syslog header around the event, empty if there was none.
    pub fn event(self, line: &'a Line<'a>, header: &Header<'a>, options: &Options) -> Event<'a> {
        let Self { version, mut wrapped, unclear_separator } = self;
        let fields = &mut wrapped.fields;
        let format = fields.peek("devTimeFormat", Some);
        let own_time = fields.take("devTime", |text| EventTime::leef(text, format, options));
        let has_time = fields.single("devTime").is_some_and(|pair| !pair.value.is_empty());
        let (time, unreadable_time) = match own_time.or_else(|| header.time(options)) {
            Some(time) => (time, own_time.is_none() && has_time),
            None => (EventTime::missing(options), true),
        };
        let mut event = Event::new(line, time);
        event.take_header(header);
        event.log_version = Some(version);
        event.warnings.unreadable_time = unreadable_time;
        event.warnings.ambiguous_fields = fields.has_repeats();
        event.warnings.unclear_separator = unclear_separator;
        event.severity_id = fields.peek("sev", |text| Some(wrapped::severity(text))).unwrap_or(0);
        wrapped.user = fields.take_text("usrName");
        let src = EndKeys { ip: "src", name: None, port: "srcPort" };
        let dst = EndKeys { ip: "dst", name: None, port: "dstPort" };
        wrapped.read_connection(&mut event, &src, &dst);
        event.wrapped = Some(Box::new(wrapped));
        event
    }
}

/// Whether a later word of a value looks like `key=`.
fn holds_attribute(value: &str) -> bool {
    value.split([' ', '\t']).skip(1).any(|word| {
        word.split_once('=').is_some_and(|(key, _)| !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric()))
    })
}

impl<'a> EventTime<'a> {
    /// `devTime`, read by `devTimeFormat`. Seconds or milliseconds since 1970 need no
    /// format.
    fn leef(text: &'a str, format: Option<&str>, options: &Options) -> Option<Self> {
        if let Some(time) = format.and_then(|format| Stamp::java(text, format, options)?.resolve(options)) {
            return Some(time);
        }
        let number: i64 = text.parse().ok().filter(|_| is_number(text))?;
        match text.len() {
            10 => Some(Self::epoch(number.checked_mul(1000)?, text)),
            13 => Some(Self::epoch(number, text)),
            _ => None,
        }
    }
}
