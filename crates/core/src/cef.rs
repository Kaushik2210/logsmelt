//! ArcSight Common Event Format, version 27 of the standard (January 2024).
//!
//! CEF only wraps an event. Nothing in it says what kind of event that is, so
//! anything that does not clearly describe a connection becomes a Base Event.
use crate::event::{Class, Endpoint, Event, Status, User};
use crate::header::Header;
use crate::line::Line;
use crate::scan::{is_host_name, is_ip, is_number, port};
use crate::sink::{Key, Sink};
use crate::time::{EventTime, Stamp};
use crate::{Options, Reason};
use std::borrow::Cow;

/// Whether a CEF event starts here. Only the start counts: anyone can get
/// `CEF:0|...` into the middle of a message.
pub fn starts(text: &str) -> bool {
    text.strip_prefix("CEF:").is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// One event, unescaped.
#[derive(Debug, Clone)]
pub struct Cef<'a> {
    version: &'a str,
    pub vendor: Cow<'a, str>,
    pub product: Cow<'a, str>,
    product_version: Cow<'a, str>,
    pub(crate) class_id: Cow<'a, str>,
    pub(crate) name: Cow<'a, str>,
    severity: Cow<'a, str>,
    /// Text between the header and the first key.
    lead: &'a str,
    extension: Extension<'a>,
    unescaped_equals: bool,
    undecoded_escape: bool,
    pub(crate) reason: Option<Cow<'a, str>>,
    user: Option<Cow<'a, str>>,
    user_uid: Option<Cow<'a, str>>,
    original_uid: Option<Cow<'a, str>>,
    /// `action_id` and its caption, or the source's word if OCSF has none.
    action: Option<(i64, Cow<'a, str>)>,
    connection: Option<Connection<'a>>,
}

#[derive(Debug, Clone)]
struct Connection<'a> {
    protocol: Option<Protocol>,
    direction_id: i64,
    application: Option<Cow<'a, str>>,
}

#[derive(Debug, Clone, Copy)]
struct Protocol {
    number: u8,
    name: Option<&'static str>,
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
    let mut cef = Cef {
        version,
        vendor,
        product,
        product_version,
        class_id,
        name,
        severity,
        lead: "",
        extension: Extension::default(),
        unescaped_equals: false,
        undecoded_escape: undecoded,
        reason: None,
        user: None,
        user_uid: None,
        original_uid: None,
        action: None,
        connection: None,
    };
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

#[derive(Debug, Clone)]
struct Pair<'a> {
    key: &'a str,
    value: Cow<'a, str>,
    /// Has a place in the event, so it is not repeated in `unmapped`.
    mapped: bool,
}

/// Sorted by key, so that repeats are neighbours, however many there are.
#[derive(Debug, Clone, Default)]
struct Extension<'a>(Vec<Pair<'a>>);

impl<'a> Extension<'a> {
    /// The value of a key that occurs once. A second one may come from text that
    /// was not escaped, and then nobody can say which of them is real.
    fn single(&mut self, key: &str) -> Option<&mut Pair<'a>> {
        let start = self.0.partition_point(|pair| pair.key < key);
        match self.0.get_mut(start..)? {
            [first, second, ..] if first.key == key && second.key == key => None,
            [first, ..] if first.key == key => Some(first),
            _ => None,
        }
    }

    fn has_repeats(&self) -> bool {
        self.0.iter().zip(self.0.iter().skip(1)).any(|(a, b)| a.key == b.key)
    }

    /// Reads a value without marking it as mapped.
    fn peek<T>(&mut self, key: &str, read: impl FnOnce(&'a str) -> Option<T>) -> Option<T> {
        match &self.single(key)?.value {
            Cow::Borrowed(value) => read(value),
            // No address, number or time contains an escape.
            Cow::Owned(_) => None,
        }
    }

    fn take<T>(&mut self, key: &str, read: impl FnOnce(&'a str) -> Option<T>) -> Option<T> {
        let value = self.peek(key, read)?;
        self.mark(key);
        Some(value)
    }

    fn mark(&mut self, key: &str) {
        if let Some(pair) = self.single(key) {
            pair.mapped = true;
        }
    }

    /// Any text but the empty one.
    fn take_text(&mut self, key: &str) -> Option<Cow<'a, str>> {
        let pair = self.single(key).filter(|pair| !pair.value.is_empty())?;
        pair.mapped = true;
        Some(std::mem::take(&mut pair.value))
    }

    fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if self.0.iter().all(|pair| pair.mapped) {
            return Ok(());
        }
        // An object of its own, so that no key in the log can pose as one of ours.
        sink.begin("extension")?;
        for same in self.0.chunk_by(|a, b| a.key == b.key) {
            match same {
                [pair] if pair.mapped => {}
                [pair] => sink.text(Key::FromLog(pair.key), &pair.value)?,
                [first, ..] => sink.list(Key::FromLog(first.key), &mut same.iter().map(|pair| pair.value.as_ref()))?,
                [] => {}
            }
        }
        sink.end()
    }
}

/// The standard says alphanumeric. Products also use these.
fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'[' | b']')
}

impl<'a> Cef<'a> {
    /// `key=value key=value`, where values may hold spaces. A key is a word of key
    /// characters right before an unescaped `=`.
    fn read_extension(&mut self, text: &'a str, max_fields: usize) -> Result<(), Reason> {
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
                        Some(key) => self.push(key, before.strip_suffix(' ').unwrap_or(before), max_fields)?,
                        None => self.lead = before.trim_matches(' '),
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
            Some(key) => self.push(key, last.trim_end_matches(' '), max_fields)?,
            None => self.lead = last.trim_matches(' '),
        }
        // Stable, so repeated values stay in the order they were written.
        self.extension.0.sort_by(|a, b| a.key.cmp(b.key));
        Ok(())
    }

    fn push(&mut self, key: &'a str, value: &'a str, max_fields: usize) -> Result<(), Reason> {
        if self.extension.0.len() >= max_fields {
            return Err(Reason::TooManyFields);
        }
        let value = unescape(value, &mut self.undecoded_escape, extension_escape);
        self.extension.0.push(Pair { key, value, mapped: false });
        Ok(())
    }

    /// `header` is the syslog header around the event, empty if there was none.
    pub fn event(mut self, line: &'a Line<'a>, header: &Header<'a>, options: &Options) -> Event<'a> {
        let (time, unreadable_time) = self.time(header, options);
        let mut event = Event::new(line, time);
        event.warnings.unreadable_time = unreadable_time;
        event.warnings.unescaped_equals = self.unescaped_equals;
        event.warnings.undecoded_escape = self.undecoded_escape;
        event.warnings.ambiguous_fields = self.extension.has_repeats();
        event.severity_id = severity(&self.severity);
        event.facility = header.priority.map(|priority| priority >> 3);
        event.program = header.program;
        event.pid = header.pid;
        event.log_version = Some(self.version);

        let device_ip = self.extension.take("dvc", address);
        let device_name = self.extension.take("dvchost", host_name);
        event.device_ip = device_ip;
        event.host = device_name;
        if device_ip.is_none() && device_name.is_none() {
            event.host = header.host;
        } else if let Some(relay) = header.host.filter(|host| device_ip != Some(host) && device_name != Some(host)) {
            event.extra.push(("syslog_host", relay));
        }

        event.count = self.extension.take("cnt", count);
        event.status = self.extension.take("outcome", |outcome| {
            Some(match outcome {
                "" => return None,
                _ if outcome.eq_ignore_ascii_case("success") => Status::Success,
                _ if outcome.eq_ignore_ascii_case("failure") => Status::Failure,
                other => Status::Other(other),
            })
        });
        self.reason = self.extension.take_text("reason");
        self.user = self.extension.take_text("suser");
        self.user_uid = self.extension.take_text("suid");
        self.original_uid = self.extension.take_text("externalId");
        // Not marked as mapped: "drop" and "reject" are both Denied.
        self.action = self.extension.single("act").filter(|act| !act.value.is_empty()).map(|act| action(&act.value));
        self.read_connection(&mut event);
        event.cef = Some(Box::new(self));
        event
    }

    /// A connection needs both ends and a port or an IP protocol.
    fn read_connection(&mut self, event: &mut Event<'a>) {
        let mut end = |ip, name, number| Endpoint {
            ip: self.extension.peek(ip, address),
            hostname: self.extension.peek(name, host_name),
            port: self.extension.peek(number, port),
        };
        let src = end("src", "shost", "spt");
        let dst = end("dst", "dhost", "dpt");
        let protocol = self.extension.peek("proto", Protocol::read);
        let named = |end: Endpoint<'_>| end.ip.is_some() || end.hostname.is_some();
        let transport = src.port.is_some() || dst.port.is_some() || protocol.is_some();
        if !(named(src) && named(dst) && transport) {
            return;
        }
        for (key, used) in [
            ("src", src.ip.is_some()),
            ("shost", src.hostname.is_some()),
            ("spt", src.port.is_some()),
            ("dst", dst.ip.is_some()),
            ("dhost", dst.hostname.is_some()),
            ("dpt", dst.port.is_some()),
            ("proto", protocol.is_some()),
        ] {
            if used {
                self.extension.mark(key);
            }
        }
        event.class = Class::NetworkActivity;
        event.src = src;
        event.dst = dst;
        let direction = self.extension.take("deviceDirection", |text| match text {
            "0" => Some(1),
            "1" => Some(2),
            _ => None,
        });
        self.connection = Some(Connection {
            protocol,
            direction_id: direction.unwrap_or(0),
            application: self.extension.take_text("app"),
        });
    }

    /// When it happened: `rt`, else `end`, else `start`, else the syslog header.
    /// The flag says that a time was there but could not be read.
    fn time(&mut self, header: &Header<'a>, options: &Options) -> (EventTime<'a>, bool) {
        let read = |text| EventTime::cef(text, options);
        let mut unreadable = false;
        if let Some(time) = self.extension.take("rt", read) {
            return (time, false);
        }
        for key in ["rt", "end", "start"] {
            if let Some(time) = self.extension.peek(key, read) {
                return (time, unreadable);
            }
            unreadable |= self.extension.single(key).is_some_and(|pair| !pair.value.is_empty());
        }
        match header.time(options) {
            Some(time) => (time, unreadable),
            None => (EventTime::missing(options), true),
        }
    }

    pub(crate) fn user(&self) -> User<'_> {
        User { name: self.user.as_deref(), uid: self.user_uid.as_deref() }
    }

    pub fn action(&self) -> Option<&str> {
        self.action.as_ref().map(|(_, name)| name.as_ref())
    }

    pub fn protocol_name(&self) -> Option<&'static str> {
        self.connection.as_ref()?.protocol?.name
    }

    pub fn application_protocol(&self) -> Option<&str> {
        self.connection.as_ref()?.application.as_deref()
    }

    pub(crate) fn write_product<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if !self.vendor.is_empty() {
            sink.text("vendor_name", &self.vendor)?;
        }
        if !self.product_version.is_empty() {
            sink.text("version", &self.product_version)?;
        }
        Ok(())
    }

    pub(crate) fn write_metadata<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        self.original_uid.as_ref().map_or(Ok(()), |uid| sink.text("original_event_uid", uid))
    }

    pub(crate) fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if let Some((id, name)) = &self.action {
            sink.int("action_id", *id)?;
            sink.text("action", name)?;
        }
        let Some(connection) = &self.connection else {
            return Ok(());
        };
        if let Some(application) = &connection.application {
            sink.text("app_protocol_name", application)?;
        }
        sink.begin("connection_info")?;
        if let Some(protocol) = connection.protocol {
            sink.int("protocol_num", protocol.number.into())?;
            if let Some(name) = protocol.name {
                sink.text("protocol_name", name)?;
            }
        }
        sink.int("direction_id", connection.direction_id)?;
        sink.end()
    }

    pub(crate) fn write_unmapped<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.text("severity", &self.severity)?;
        if !self.lead.is_empty() {
            sink.text("extra_fields", self.lead)?;
        }
        self.extension.write(sink)
    }
}

impl Protocol {
    /// A number, or a name from IANA's protocol numbers.
    fn read(text: &str) -> Option<Self> {
        const NAMES: [(u8, &str); 10] = [
            (1, "icmp"),
            (2, "igmp"),
            (6, "tcp"),
            (17, "udp"),
            (47, "gre"),
            (50, "esp"),
            (51, "ah"),
            (58, "ipv6-icmp"),
            (89, "ospfigp"),
            (132, "sctp"),
        ];
        if is_number(text) {
            let number = text.parse().ok()?;
            let name = NAMES.iter().find(|(n, _)| *n == number).map(|(_, name)| *name);
            return Some(Self { number, name });
        }
        let (number, name) = NAMES.iter().find(|(_, name)| name.eq_ignore_ascii_case(text))?;
        Some(Self { number: *number, name: Some(name) })
    }
}

fn address(text: &str) -> Option<&str> {
    is_ip(text).then_some(text)
}

fn host_name(text: &str) -> Option<&str> {
    (is_host_name(text) && !is_ip(text)).then_some(text)
}

fn count(text: &str) -> Option<u32> {
    text.parse().ok().filter(|count| is_number(text) && *count > 0)
}

/// Agent severity to `severity_id`: Low, Medium, High and Very-High become Low,
/// Medium, High and Critical.
fn severity(text: &str) -> i64 {
    const NAMES: [(&str, i64); 4] = [("low", 2), ("medium", 3), ("high", 4), ("very-high", 5)];
    match text {
        "1" | "2" | "3" => 2,
        "4" | "5" | "6" => 3,
        "7" | "8" => 4,
        "9" | "10" => 5,
        _ => NAMES.iter().find(|(name, _)| name.eq_ignore_ascii_case(text)).map_or(0, |(_, id)| *id),
    }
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
        Some(Self { epoch_ms, offset_minutes: None, original: Some(text), inferred: Default::default() })
    }
}
