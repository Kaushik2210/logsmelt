//! ArcSight Common Event Format, version 27 of the standard (January 2024).
use crate::event::{Event, Status};
use crate::header::Header;
use crate::line::Line;
use crate::scan::is_number;
use crate::time::{EventTime, Stamp};
use crate::wrapped::{self, EndKeys, Fields, Wrapped, address, host_name};
use crate::{Options, Reason};
use std::borrow::Cow;

/// One event, unescaped.
pub struct Cef<'a> {
    version: &'a str,
    wrapped: Wrapped<'a>,
    unescaped_equals: bool,
    undecoded_escape: bool,
}

/// `CEF:Version|Vendor|Product|Version|Message ID|Name|Severity|[Extension]`
pub fn parse(text: &str, max_fields: usize) -> Result<Cef<'_>, Reason> {
    let rest = text.strip_prefix("CEF:").ok_or(Reason::MissingHeader)?;
    let (version, rest) = rest.split_once('|').ok_or(Reason::MissingFields)?;
    if !matches!(version, "0" | "1") {
        return Err(if is_number(version) { Reason::UnsupportedVersion } else { Reason::MissingHeader });
    }
    let mut undecoded = false;
    let mut field = |rest| header_field(rest, &mut undecoded).ok_or(Reason::MissingFields);
    let (vendor, rest) = field(rest)?;
    let (product, rest) = field(rest)?;
    let (product_version, rest) = field(rest)?;
    let (class_id, rest) = field(rest)?;
    let (name, rest) = field(rest)?;
    let (severity, rest) = field(rest)?;
    let wrapped = Wrapped {
        format: "cef",
        fields_name: "extension",
        vendor,
        product,
        product_version,
        event_id: class_id,
        name,
        severity: Some(severity),
        ..Wrapped::default()
    };
    let mut cef = Cef { version, wrapped, unescaped_equals: false, undecoded_escape: undecoded };
    cef.read_extension(rest, max_fields)?;
    Ok(cef)
}

/// A header field up to its `|`, and the text after that.
fn header_field<'a>(text: &'a str, undecoded: &mut bool) -> Option<(Cow<'a, str>, &'a str)> {
    let mut bytes = text.bytes().enumerate();
    while let Some((at, byte)) = bytes.next() {
        match byte {
            b'|' => {
                let (value, rest) = text.split_at_checked(at)?;
                // The note on the message ID asks for `=`, `%` and `#` to be escaped too.
                let value = unescape(value, undecoded, |c| matches!(c, '|' | '\\' | '=' | '%' | '#').then_some(c));
                return Some((value, rest.strip_prefix('|')?));
            }
            b'\\' => {
                bytes.next();
            }
            _ => {}
        }
    }
    None
}

/// An escape in an extension value.
fn extension_escape(c: char) -> Option<char> {
    match c {
        '\\' | '=' => Some(c),
        'n' => Some('\n'),
        'r' => Some('\r'),
        // Not needed there, but some products escape it as in the header.
        '|' => Some(c),
        _ => None,
    }
}

/// A backslash that `decode` does not know is kept, and `undecoded` is set.
fn unescape<'a>(text: &'a str, undecoded: &mut bool, decode: impl Fn(char) -> Option<char>) -> Cow<'a, str> {
    if !text.contains('\\') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let decoded = if c == '\\' { chars.peek().and_then(|next| decode(*next)) } else { None };
        *undecoded |= c == '\\' && decoded.is_none();
        if decoded.is_some() {
            chars.next();
        }
        out.push(decoded.unwrap_or(c));
    }
    Cow::Owned(out)
}

/// The standard says alphanumeric. Products also use these.
fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'[' | b']')
}

impl<'a> Cef<'a> {
    /// `key=value key=value`, where values may hold spaces. A key is a word of key
    /// characters right before an unescaped `=`.
    fn read_extension(&mut self, text: &'a str, max_fields: usize) -> Result<(), Reason> {
        let mut pairs = Vec::new();
        let mut key: Option<&str> = None;
        let mut value_start = 0_usize;
        let mut word_start = 0_usize;
        // The word so far could be a key. Tracked here, so that no byte is read twice.
        let mut is_key = true;
        let mut bytes = text.bytes().enumerate().peekable();
        while let Some((at, byte)) = bytes.next() {
            match byte {
                b' ' => {
                    word_start = at.saturating_add(1);
                    is_key = true;
                }
                b'\\' => {
                    bytes.next_if(|(_, next)| extension_escape(char::from(*next)).is_some());
                    is_key = false;
                }
                b'=' if is_key && word_start < at => {
                    let before = text.get(value_start..word_start).unwrap_or_default();
                    match key {
                        // Only the last space before a key is a separator.
                        Some(key) => {
                            self.push(&mut pairs, key, before.strip_suffix(' ').unwrap_or(before), max_fields)?
                        }
                        None => self.wrapped.lead = before.trim_matches(' '),
                    }
                    key = text.get(word_start..at);
                    value_start = at.saturating_add(1);
                    is_key = false;
                }
                b'=' => {
                    self.unescaped_equals = true;
                    is_key = false;
                }
                _ => is_key = is_key && is_key_byte(byte),
            }
        }
        let last = text.get(value_start..).unwrap_or_default();
        match key {
            Some(key) => self.push(&mut pairs, key, last.trim_end_matches(' '), max_fields)?,
            None => self.wrapped.lead = last.trim_matches(' '),
        }
        self.wrapped.fields = Fields::new(pairs.into_iter());
        Ok(())
    }

    fn push(
        &mut self,
        pairs: &mut Vec<(&'a str, Cow<'a, str>)>,
        key: &'a str,
        value: &'a str,
        max_fields: usize,
    ) -> Result<(), Reason> {
        if pairs.len() >= max_fields {
            return Err(Reason::TooManyFields);
        }
        pairs.push((key, unescape(value, &mut self.undecoded_escape, extension_escape)));
        Ok(())
    }

    /// `header` is the syslog header around the event, empty if there was none.
    pub fn event(mut self, line: &'a Line<'a>, header: &Header<'a>, options: &Options) -> Event<'a> {
        let (time, unreadable_time) = self.time(header, options);
        let Self { version, mut wrapped, .. } = self;
        let mut event = Event::new(line, time);
        event.take_header(header);
        event.warnings.unreadable_time = unreadable_time;
        event.warnings.unescaped_equals = self.unescaped_equals;
        event.warnings.undecoded_escape = self.undecoded_escape;
        event.warnings.ambiguous_fields = wrapped.fields.has_repeats();
        event.severity_id = wrapped.severity.as_deref().map_or(0, severity);
        event.log_version = Some(version);

        let device_ip = wrapped.fields.take("dvc", address);
        let device_name = wrapped.fields.take("dvchost", host_name);
        if device_ip.is_some() || device_name.is_some() {
            event.device_ip = device_ip;
            event.host = device_name;
            let relay = header.host.filter(|host| device_ip != Some(host) && device_name != Some(host));
            event.extra.extend(relay.map(|relay| ("syslog_host", relay)));
        }

        event.count = wrapped.fields.take("cnt", count);
        event.status = wrapped.fields.take("outcome", |outcome| {
            Some(match outcome {
                "" => return None,
                _ if outcome.eq_ignore_ascii_case("success") => Status::Success,
                _ if outcome.eq_ignore_ascii_case("failure") => Status::Failure,
                other => Status::Other(other),
            })
        });
        wrapped.reason = wrapped.fields.take_text("reason");
        wrapped.user = wrapped.fields.take_text("suser");
        wrapped.user_uid = wrapped.fields.take_text("suid");
        wrapped.original_uid = wrapped.fields.take_text("externalId");
        // Not marked as mapped: "drop" and "reject" are both Denied.
        wrapped.action = wrapped.fields.single("act").filter(|act| !act.value.is_empty()).map(|act| action(&act.value));
        let src = EndKeys { ip: "src", name: Some("shost"), port: "spt" };
        let dst = EndKeys { ip: "dst", name: Some("dhost"), port: "dpt" };
        if wrapped.read_connection(&mut event, &src, &dst).is_some() {
            let direction = wrapped.fields.take("deviceDirection", |text| match text {
                "0" => Some(1),
                "1" => Some(2),
                _ => None,
            });
            let application = wrapped.fields.take_text("app");
            if let Some(connection) = &mut wrapped.connection {
                connection.direction_id = direction.unwrap_or(0);
                connection.application = application;
            }
        }
        event.wrapped = Some(Box::new(wrapped));
        event
    }

    /// When it happened: `rt`, else `end`, else `start`, else the syslog header.
    /// The flag says that a time was there but could not be read.
    fn time(&mut self, header: &Header<'a>, options: &Options) -> (EventTime<'a>, bool) {
        let read = |text| EventTime::cef(text, options);
        let mut unreadable = false;
        if let Some(time) = self.wrapped.fields.take("rt", read) {
            return (time, false);
        }
        for key in ["rt", "end", "start"] {
            if let Some(time) = self.wrapped.fields.peek(key, read) {
                return (time, unreadable);
            }
            unreadable |= self.wrapped.fields.single(key).is_some_and(|pair| !pair.value.is_empty());
        }
        match header.time(options) {
            Some(time) => (time, unreadable),
            None => (EventTime::missing(options), true),
        }
    }
}

fn count(text: &str) -> Option<u32> {
    text.parse().ok().filter(|count| is_number(text) && *count > 0)
}

/// Agent severity to `severity_id`: Low, Medium, High and Very-High become Low,
/// Medium, High and Critical.
fn severity(text: &str) -> i64 {
    const NAMES: [(&str, i64); 4] = [("low", 2), ("medium", 3), ("high", 4), ("very-high", 5)];
    let named = NAMES.iter().find(|(name, _)| name.eq_ignore_ascii_case(text));
    named.map_or_else(|| wrapped::severity(text), |(_, id)| *id)
}

/// Only plain words are translated. Anything else is Other with the word itself.
fn action(text: &str) -> (i64, Cow<'static, str>) {
    const ALLOWED: [&str; 7] = ["allow", "allowed", "accept", "accepted", "permit", "permitted", "pass"];
    const DENIED: [&str; 8] = ["deny", "denied", "block", "blocked", "drop", "dropped", "reject", "rejected"];
    let is = |word: &&str| word.eq_ignore_ascii_case(text);
    if ALLOWED.iter().any(is) {
        (1, Cow::Borrowed("Allowed"))
    } else if DENIED.iter().any(is) {
        (2, Cow::Borrowed("Denied"))
    } else {
        (99, Cow::Owned(text.to_owned()))
    }
}

impl<'a> EventTime<'a> {
    /// Appendix A: milliseconds since 1970, or `MMM dd [yyyy] HH:mm:ss[.SSS] [zzz]`.
    fn cef(text: &'a str, options: &Options) -> Option<Self> {
        if !is_number(text) {
            return Stamp::cef(text)?.resolve(options);
        }
        // 1973 to 5138. Seconds or microseconds would fall outside.
        let epoch_ms = Some(text).filter(|text| (12..=14).contains(&text.len()))?.parse().ok()?;
        Some(Self::epoch(epoch_ms, text))
    }
}
