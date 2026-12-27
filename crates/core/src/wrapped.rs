//! What CEF and LEEF have in common: a header that names a product, around fields
//! that the product chose.
//!
//! Nothing in them says what kind of event they carry, so anything that does not
//! clearly describe a connection becomes a Base Event.
use crate::event::{Class, Endpoint, Event, User};
use crate::header::Header;
use crate::line::Line;
use crate::scan::{is_host_name, is_ip, is_number, port};
use crate::sink::{Key, Sink};
use crate::{Format, Options, Reason, cef, leef};
use std::borrow::Cow;

/// The format of the event that starts here. Only the start counts: anyone can get
/// `CEF:0|...` into the middle of a message.
pub fn starts(text: &str) -> Option<Format> {
    let (name, rest) = text.split_at_checked(text.bytes().take(5).position(|b| b == b':')?)?;
    let versioned = rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
    match name {
        "CEF" if versioned => Some(Format::Cef),
        "LEEF" if versioned => Some(Format::Leef),
        _ => None,
    }
}

/// Reads `text` as a CEF or LEEF event. `header` is the syslog header around it,
/// empty if there was none.
pub fn parse<'a>(
    format: Format,
    text: &'a str,
    line: &'a Line<'a>,
    header: &Header<'a>,
    options: &Options,
) -> Result<Event<'a>, Reason> {
    Ok(match format {
        Format::Leef => leef::parse(text, options.max_fields)?.event(line, header, options),
        _ => cef::parse(text, options.max_fields)?.event(line, header, options),
    })
}

/// Why `text` is not a complete event of `format`.
pub fn failure(format: Format, text: &str, max_fields: usize) -> Option<Reason> {
    match format {
        Format::Leef => leef::parse(text, max_fields).err(),
        _ => cef::parse(text, max_fields).err(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct Wrapped<'a> {
    pub(crate) format: &'static str,
    /// What the format calls its fields. They are kept under this name.
    pub(crate) fields_name: &'static str,
    pub vendor: Cow<'a, str>,
    pub product: Cow<'a, str>,
    pub(crate) product_version: Cow<'a, str>,
    /// Which kind of event this is for the product.
    pub(crate) event_id: Cow<'a, str>,
    /// The event ID again if the format has no name for events.
    pub(crate) name: Cow<'a, str>,
    /// As written, if the header has one.
    pub(crate) severity: Option<Cow<'a, str>>,
    /// Text between the header and the first key.
    pub(crate) lead: &'a str,
    pub(crate) fields: Fields<'a>,
    pub(crate) reason: Option<Cow<'a, str>>,
    pub(crate) user: Option<Cow<'a, str>>,
    pub(crate) user_uid: Option<Cow<'a, str>>,
    pub(crate) original_uid: Option<Cow<'a, str>>,
    /// `action_id` and its caption, or the source's word if OCSF has none.
    pub(crate) action: Option<(i64, Cow<'a, str>)>,
    pub(crate) connection: Option<Connection<'a>>,
}

/// The keys for the address, host name and port of one end, as far as they exist.
pub struct EndKeys {
    pub ip: &'static str,
    pub name: Option<&'static str>,
    pub port: &'static str,
}

impl<'a> Wrapped<'a> {
    /// Makes this a Network Activity event if both ends and a port or an IP protocol
    /// are given. Both formats call the protocol `proto`.
    pub fn read_connection(
        &mut self,
        event: &mut Event<'a>,
        src: &EndKeys,
        dst: &EndKeys,
    ) -> Option<&mut Connection<'a>> {
        let mut end = |keys: &EndKeys| Endpoint {
            ip: self.fields.peek(keys.ip, address),
            hostname: keys.name.and_then(|key| self.fields.peek(key, host_name)),
            port: self.fields.peek(keys.port, port),
        };
        let ends = [(src, end(src)), (dst, end(dst))];
        let protocol = self.fields.peek("proto", Protocol::read);
        let named = ends.iter().all(|(_, end)| end.ip.is_some() || end.hostname.is_some());
        if !named || (protocol.is_none() && ends.iter().all(|(_, end)| end.port.is_none())) {
            return None;
        }
        for (keys, end) in ends {
            let used = [
                end.ip.map(|_| keys.ip),
                end.hostname.and(keys.name),
                end.port.map(|_| keys.port),
                protocol.map(|_| "proto"),
            ];
            used.into_iter().flatten().for_each(|key| self.fields.mark(key));
        }
        let [(_, src), (_, dst)] = ends;
        event.class = Class::NetworkActivity;
        event.src = src;
        event.dst = dst;
        Some(self.connection.insert(Connection { protocol, direction_id: 0, application: None }))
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
        if let Some(severity) = &self.severity {
            sink.text("severity", severity)?;
        }
        if !self.lead.is_empty() {
            sink.text("extra_fields", self.lead)?;
        }
        self.fields.write(self.fields_name, sink)
    }
}

#[derive(Debug, Clone)]
pub struct Connection<'a> {
    protocol: Option<Protocol>,
    pub direction_id: i64,
    pub application: Option<Cow<'a, str>>,
}

#[derive(Debug, Clone, Copy)]
pub struct Protocol {
    number: u8,
    name: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct Pair<'a> {
    pub key: &'a str,
    pub value: Cow<'a, str>,
    /// Has a place in the event, so it is not repeated in `unmapped`.
    mapped: bool,
}

/// Sorted by key, so that repeats are neighbours, however many there are.
#[derive(Debug, Clone, Default)]
pub struct Fields<'a>(Vec<Pair<'a>>);

impl<'a> Fields<'a> {
    /// The sort is stable, so repeated values stay in the order they were written.
    pub fn new(pairs: impl Iterator<Item = (&'a str, Cow<'a, str>)>) -> Self {
        let mut pairs: Vec<_> = pairs.map(|(key, value)| Pair { key, value, mapped: false }).collect();
        pairs.sort_by(|a, b| a.key.cmp(b.key));
        Self(pairs)
    }

    /// The value of a key that occurs once. A second one may come from text that
    /// was not escaped, and then nobody can say which of them is real.
    pub fn single(&mut self, key: &str) -> Option<&mut Pair<'a>> {
        let start = self.0.partition_point(|pair| pair.key < key);
        match self.0.get_mut(start..)? {
            [first, second, ..] if first.key == key && second.key == key => None,
            [first, ..] if first.key == key => Some(first),
            _ => None,
        }
    }

    pub fn has_repeats(&self) -> bool {
        self.0.iter().zip(self.0.iter().skip(1)).any(|(a, b)| a.key == b.key)
    }

    /// Reads a value without marking it as mapped.
    pub fn peek<T>(&mut self, key: &str, read: impl FnOnce(&'a str) -> Option<T>) -> Option<T> {
        match &self.single(key)?.value {
            Cow::Borrowed(value) => read(value),
            // No address, number or time contains an escape.
            Cow::Owned(_) => None,
        }
    }

    pub fn take<T>(&mut self, key: &str, read: impl FnOnce(&'a str) -> Option<T>) -> Option<T> {
        let value = self.peek(key, read)?;
        self.mark(key);
        Some(value)
    }

    pub fn mark(&mut self, key: &str) {
        if let Some(pair) = self.single(key) {
            pair.mapped = true;
        }
    }

    /// Any text but the empty one.
    pub fn take_text(&mut self, key: &str) -> Option<Cow<'a, str>> {
        let pair = self.single(key).filter(|pair| !pair.value.is_empty())?;
        pair.mapped = true;
        Some(std::mem::take(&mut pair.value))
    }

    fn write<S: Sink>(&self, name: &'static str, sink: &mut S) -> Result<(), S::Error> {
        if self.0.iter().all(|pair| pair.mapped) {
            return Ok(());
        }
        // An object of its own, so that no key in the log can pose as one of ours.
        sink.begin(name)?;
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

pub fn address(text: &str) -> Option<&str> {
    is_ip(text).then_some(text)
}

pub fn host_name(text: &str) -> Option<&str> {
    (is_host_name(text) && !is_ip(text)).then_some(text)
}

/// CEF's bands for 1 to 10. LEEF only says which end is the higher one.
pub fn severity(text: &str) -> i64 {
    match text {
        "1" | "2" | "3" => 2,
        "4" | "5" | "6" => 3,
        "7" | "8" => 4,
        "9" | "10" => 5,
        _ => 0,
    }
}
