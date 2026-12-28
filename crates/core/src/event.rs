use crate::cloudtrail::Trail;
use crate::combined::{Http, Url};
use crate::header::Header;
use crate::json::JsonSink;
use crate::line::Line;
use crate::rfc5424::StructuredData;
use crate::scan::is_ip;
use crate::sink::Sink;
use crate::time::EventTime;
use crate::wrapped::Wrapped;

pub const OCSF_VERSION: &str = "1.10.0";

/// The OCSF classes the parsers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Base,
    Authentication,
    SshActivity,
    HttpActivity,
    NetworkActivity,
    ApiActivity,
    UserManagement,
    GroupManagement,
}

impl Class {
    pub fn uid(self) -> i64 {
        match self {
            Class::Base => 0,
            Class::Authentication => 3002,
            Class::SshActivity => 4007,
            Class::HttpActivity => 4002,
            Class::NetworkActivity => 4001,
            Class::ApiActivity => 6003,
            Class::UserManagement => 3007,
            Class::GroupManagement => 3006,
        }
    }

    pub fn category_uid(self) -> i64 {
        match self {
            Class::Base => 0,
            Class::Authentication | Class::UserManagement | Class::GroupManagement => 3,
            Class::ApiActivity => 6,
            Class::SshActivity | Class::HttpActivity | Class::NetworkActivity => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<'a> {
    Success,
    Failure,
    /// Neither; the text says what the source called it.
    Other(&'a str),
}

impl<'a> Status<'a> {
    pub fn id(self) -> i64 {
        match self {
            Status::Success => 1,
            Status::Failure => 2,
            Status::Other(_) => 99,
        }
    }

    pub fn name(self) -> &'a str {
        match self {
            Status::Success => "Success",
            Status::Failure => "Failure",
            Status::Other(name) => name,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct User<'a> {
    pub name: Option<&'a str>,
    pub uid: Option<&'a str>,
}

impl<'a> User<'a> {
    pub fn named(name: &'a str) -> Self {
        Self { name: Some(name), uid: None }
    }

    fn write<S: Sink>(&self, key: &'static str, sink: &mut S) -> Result<(), S::Error> {
        if self.name.is_none() && self.uid.is_none() {
            return Ok(());
        }
        sink.begin(key)?;
        optional(sink, "name", self.name)?;
        optional(sink, "uid", self.uid)?;
        sink.end()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Endpoint<'a> {
    pub ip: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub port: Option<u16>,
}

impl Endpoint<'_> {
    pub fn is_empty(&self) -> bool {
        self.ip.is_none() && self.hostname.is_none() && self.port.is_none()
    }

    fn write<S: Sink>(&self, key: &'static str, sink: &mut S) -> Result<(), S::Error> {
        if self.is_empty() {
            return Ok(());
        }
        sink.begin(key)?;
        optional(sink, "hostname", self.hostname)?;
        optional(sink, "ip", self.ip)?;
        if let Some(port) = self.port {
            sink.int("port", port.into())?;
        }
        sink.end()
    }
}

/// Things about the line that a reader of the event should know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Warnings {
    /// Attacker-chosen text looks like a field, so another reading is possible.
    pub ambiguous_fields: bool,
    pub invalid_utf8: bool,
    pub control_characters: bool,
    /// The header breaks a rule of its RFC, but what it means is clear.
    pub nonstandard_header: bool,
    /// The structured data could not be read and was left in the message.
    pub malformed_structured_data: bool,
    /// The server refused the login, so the user name is only a claim.
    pub unverified_user: bool,
    /// An escape does not stand for valid text, so its field is kept as written.
    pub undecoded_escape: bool,
    /// An `=` in a CEF value was not escaped. The sender may not escape at all, and
    /// then text in one value can pose as another field.
    pub unescaped_equals: bool,
    /// The event carries a time that could not be read, so another one was used.
    pub unreadable_time: bool,
    /// The message starts like CEF but could not be read as that.
    pub malformed_cef: bool,
    pub malformed_leef: bool,
    /// LEEF attributes were not separated as the format says, so where one ends is
    /// not certain.
    pub unclear_separator: bool,
}

impl Warnings {
    pub fn names(self) -> impl Iterator<Item = &'static str> + Clone {
        [
            self.ambiguous_fields.then_some("ambiguous_fields"),
            self.invalid_utf8.then_some("invalid_utf8"),
            self.control_characters.then_some("control_characters"),
            self.nonstandard_header.then_some("nonstandard_header"),
            self.malformed_structured_data.then_some("malformed_structured_data"),
            self.unverified_user.then_some("unverified_user"),
            self.undecoded_escape.then_some("undecoded_escape"),
            self.unescaped_equals.then_some("unescaped_equals"),
            self.unreadable_time.then_some("unreadable_time"),
            self.malformed_cef.then_some("malformed_cef"),
            self.malformed_leef.then_some("malformed_leef"),
            self.unclear_separator.then_some("unclear_separator"),
        ]
        .into_iter()
        .flatten()
    }
}

/// One OCSF event that borrows from its log line.
#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub class: Class,
    pub activity_id: i64,
    /// `Event::code`, `product`, `message`, `status_code` and `status_detail` cover every format.
    pub(crate) code: &'static str,
    pub(crate) product: &'a str,
    pub time: EventTime<'a>,
    pub severity_id: i64,
    pub facility: Option<u8>,
    pub status: Option<Status<'a>>,
    pub(crate) status_code: Option<&'a str>,
    pub(crate) status_detail: Option<&'a str>,
    pub(crate) message: &'a str,
    pub raw: &'a str,
    pub invalid_bytes: Option<&'a [u8]>,
    pub host: Option<&'a str>,
    /// Only if the line gives it apart from `host`.
    pub device_ip: Option<&'a str>,
    pub program: Option<&'a str>,
    pub pid: Option<&'a str>,
    /// `Event::user` covers every format.
    pub(crate) user: User<'a>,
    /// Who acted, for messages about accounts. `Event::actor` covers every class.
    pub actor: User<'a>,
    pub src: Endpoint<'a>,
    pub dst: Endpoint<'a>,
    pub service: Option<&'a str>,
    /// The logon came in over SSH.
    pub over_ssh: bool,
    pub switches_user: bool,
    pub count: Option<u32>,
    pub invalid_user: bool,
    /// The class needs a user but the line names none, so `user.name` is a stand-in.
    pub user_missing: bool,
    /// Fields that have no place in the OCSF class.
    pub extra: Vec<(&'static str, &'a str)>,
    pub structured_data: StructuredData<'a>,
    /// Version of the syslog protocol, CEF, LEEF or CloudTrail, if the line says so.
    pub log_version: Option<&'a str>,
    pub http: Option<Box<Http<'a>>>,
    /// What the product said, for CEF and LEEF.
    pub wrapped: Option<Box<Wrapped<'a>>>,
    pub trail: Option<Box<Trail<'a>>>,
    pub warnings: Warnings,
}

impl<'a> Event<'a> {
    /// A Base Event with the parts that every format has.
    pub(crate) fn new(line: &'a Line<'a>, time: EventTime<'a>) -> Self {
        Self {
            class: Class::Base,
            activity_id: 0,
            code: "unrecognized",
            product: "unknown",
            time,
            severity_id: 0,
            facility: None,
            status: None,
            status_code: None,
            status_detail: None,
            message: "",
            raw: line.text(),
            invalid_bytes: line.invalid_bytes(),
            host: None,
            device_ip: None,
            program: None,
            pid: None,
            user: User::default(),
            actor: User::default(),
            src: Endpoint::default(),
            dst: Endpoint::default(),
            service: None,
            over_ssh: false,
            switches_user: false,
            count: None,
            invalid_user: false,
            user_missing: false,
            extra: Vec::new(),
            structured_data: StructuredData::default(),
            log_version: None,
            http: None,
            wrapped: None,
            trail: None,
            warnings: Warnings {
                invalid_utf8: line.invalid_bytes().is_some(),
                control_characters: has_control(line.text()),
                ..Warnings::default()
            },
        }
    }

    /// Everything but the time and the message.
    pub(crate) fn take_header(&mut self, header: &Header<'a>) {
        self.facility = header.priority.map(|priority| priority >> 3);
        self.host = header.host;
        self.program = header.program;
        self.pid = header.pid;
    }

    pub fn actor(&self) -> User<'_> {
        match (&self.http, &self.wrapped, &self.trail) {
            (Some(http), ..) => http.user(),
            (_, Some(wrapped), _) => wrapped.user(),
            (.., Some(trail)) => trail.identity.user(),
            _ => self.actor,
        }
    }

    pub fn user(&self) -> User<'_> {
        self.trail.as_ref().map_or(self.user, |trail| trail.user(self.class))
    }

    pub fn code(&self) -> Option<&str> {
        if let Some(trail) = &self.trail {
            return trail.event_type.as_deref();
        }
        match &self.wrapped {
            Some(wrapped) => (!wrapped.event_id.is_empty()).then_some(wrapped.event_id.as_ref()),
            None => Some(self.code),
        }
    }

    pub fn product(&self) -> &str {
        match &self.wrapped {
            Some(wrapped) if wrapped.product.is_empty() => "unknown",
            Some(wrapped) => &wrapped.product,
            None if self.trail.is_some() => "CloudTrail",
            None => self.product,
        }
    }

    pub fn vendor(&self) -> Option<&str> {
        match &self.wrapped {
            Some(wrapped) => Some(wrapped.vendor.as_ref()).filter(|name| !name.is_empty()),
            None => self.trail.as_ref().map(|_| "AWS"),
        }
    }

    pub fn message(&self) -> &str {
        if let Some(trail) = &self.trail {
            return trail.message();
        }
        self.wrapped.as_ref().map_or(self.message, |wrapped| wrapped.name.as_ref())
    }

    pub fn status_code(&self) -> Option<&str> {
        self.trail.as_ref().map_or(self.status_code, |trail| trail.error_code.as_deref())
    }

    pub fn status_detail(&self) -> Option<&str> {
        if let Some(trail) = &self.trail {
            return trail.error_message.as_deref();
        }
        self.wrapped.as_ref().map_or(self.status_detail, |wrapped| wrapped.reason.as_deref())
    }

    /// Only for activities without a number in OCSF.
    pub fn activity_name(&self) -> Option<&str> {
        match &self.trail {
            Some(trail) => trail.activity_name(),
            None => self.http.as_ref()?.other_method(),
        }
    }

    fn log_format(&self) -> &'static str {
        match (&self.http, &self.wrapped) {
            _ if self.trail.is_some() => "cloudtrail",
            (_, Some(wrapped)) => wrapped.format,
            (None, _) => "syslog",
            (Some(http), _) if http.common => "common",
            _ => "combined",
        }
    }

    pub fn type_uid(&self) -> i64 {
        self.class.uid().saturating_mul(100).saturating_add(self.activity_id)
    }

    pub fn facility_name(&self) -> Option<&'static str> {
        const NAMES: [&str; 24] = [
            "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
            "ntp", "audit", "console", "cron2", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
            "local7",
        ];
        NAMES.get(usize::from(self.facility?)).copied()
    }

    /// The host that wrote the log. Both syslog RFCs let it give an address instead
    /// of a name.
    pub fn device(&self) -> Endpoint<'a> {
        match self.host {
            Some(host) if is_ip(host) => Endpoint { ip: Some(host), ..Endpoint::default() },
            host => Endpoint { hostname: host, ip: self.device_ip, port: None },
        }
    }

    /// Where the connection went: the host that wrote the log, for classes that describe a connection to it.
    pub fn destination(&self) -> Endpoint<'a> {
        match self.class {
            Class::Base | Class::NetworkActivity => self.dst,
            _ => {
                let device = self.device();
                Endpoint { ip: self.dst.ip.or(device.ip), hostname: self.dst.hostname.or(device.hostname), ..self.dst }
            }
        }
    }

    pub fn write_json(&self, out: &mut Vec<u8>) {
        let mut sink = JsonSink::new(out);
        let Ok(()) = self.write(&mut sink);
        sink.finish();
    }

    /// The contents of `unmapped` as one JSON object.
    pub fn write_unmapped_json(&self, out: &mut Vec<u8>) {
        let mut sink = JsonSink::new(out);
        let Ok(()) = self.write_unmapped(&mut sink);
        sink.finish();
    }

    pub fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.int("class_uid", self.class.uid())?;
        sink.int("category_uid", self.class.category_uid())?;
        sink.int("activity_id", self.activity_id)?;
        optional(sink, "activity_name", self.activity_name())?;
        sink.int("type_uid", self.type_uid())?;
        sink.int("severity_id", self.severity_id)?;
        sink.int("time", self.time.epoch_ms)?;
        if let Some(minutes) = self.time.offset_minutes {
            sink.int("timezone_offset", minutes.into())?;
        }
        if let Some(status) = self.status {
            sink.int("status_id", status.id())?;
            sink.text("status", status.name())?;
        }
        optional(sink, "status_code", self.status_code())?;
        optional(sink, "status_detail", self.status_detail())?;
        if let Some(count) = self.count {
            sink.int("count", count.into())?;
        }
        sink.text("message", self.message())?;
        self.write_metadata(sink)?;
        let device = self.device();
        if !device.is_empty() {
            sink.begin("device")?;
            optional(sink, "hostname", device.hostname)?;
            optional(sink, "ip", device.ip)?;
            sink.int("type_id", 0)?;
            sink.end()?;
        }
        if self.trail.is_none() && self.actor() != User::default() {
            sink.begin("actor")?;
            self.actor().write("user", sink)?;
            sink.end()?;
        }
        self.user.write("user", sink)?;
        self.src.write("src_endpoint", sink)?;
        self.destination().write("dst_endpoint", sink)?;
        if let Some(service) = self.service {
            sink.begin("service")?;
            sink.text("name", service)?;
            sink.end()?;
        }
        if self.over_ssh {
            // OCSF has no number for SSH, so 99 (Other) with the name.
            sink.int("auth_protocol_id", 99)?;
            sink.text("auth_protocol", "SSH")?;
            sink.int("logon_type_id", 3)?;
            sink.flag("is_remote", true)?;
        }
        if self.switches_user {
            sink.int("account_switch_type_id", 1)?;
        }
        if let Some(http) = &self.http {
            http.write(sink)?;
        }
        if let Some(wrapped) = &self.wrapped {
            wrapped.write(sink)?;
        }
        if let Some(trail) = &self.trail {
            trail.write(self.class, sink)?;
        }
        sink.text("raw_data", self.raw)?;
        sink.begin("unmapped")?;
        self.write_unmapped(sink)?;
        sink.end()
    }

    fn write_metadata<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.begin("metadata")?;
        sink.text("version", OCSF_VERSION)?;
        // The profiles that `device` and `actor`, `action`, and `cloud` belong to.
        let cloud = self.trail.is_some();
        let host = match &self.trail {
            // The API classes have an actor of their own.
            Some(trail) => self.class == Class::Base && trail.identity.is_actor(),
            None => !self.device().is_empty() || self.actor() != User::default(),
        };
        let control = self.wrapped.as_ref().is_some_and(|wrapped| wrapped.action().is_some());
        if host || control || cloud {
            let names = [host.then_some("host"), control.then_some("security_control"), cloud.then_some("cloud")];
            sink.list("profiles", &mut names.into_iter().flatten())?;
        }
        sink.begin("product")?;
        sink.text("name", self.product())?;
        if let Some(wrapped) = &self.wrapped {
            wrapped.write_product(sink)?;
        }
        if let Some(trail) = &self.trail {
            trail.write_product(sink)?;
        }
        sink.end()?;
        optional(sink, "event_code", self.code())?;
        sink.text("log_format", self.log_format())?;
        optional(sink, "log_version", self.log_version)?;
        optional(sink, "log_provider", self.program)?;
        if let (Some(facility), Some(name)) = (self.facility, self.facility_name()) {
            sink.int("log_facility_id", facility.into())?;
            sink.text("log_facility", name)?;
        }
        optional(sink, "original_time", self.time.original)?;
        if let Some(wrapped) = &self.wrapped {
            wrapped.write_metadata(sink)?;
        }
        if let Some(trail) = &self.trail {
            trail.write_metadata(sink)?;
        }
        sink.end()
    }

    fn write_unmapped<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        optional(sink, "pid", self.pid)?;
        for (key, value) in &self.extra {
            sink.text(*key, value)?;
        }
        if let Some(wrapped) = &self.wrapped {
            wrapped.write_unmapped(sink)?;
        }
        if let Some(trail) = &self.trail {
            trail.write_unmapped(sink)?;
        }
        if !self.structured_data.is_empty() {
            sink.begin("structured_data")?;
            self.structured_data.write(sink)?;
            sink.end()?;
        }
        if self.invalid_user {
            sink.flag("invalid_user", true)?;
        }
        if self.user_missing {
            sink.flag("user_missing", true)?;
        }
        let mut inferred = self.time.inferred.names();
        if inferred.clone().next().is_some() {
            sink.list("time_inferred", &mut inferred)?;
        }
        let mut warnings = self.warnings.names();
        if warnings.clone().next().is_some() {
            sink.list("parse_warnings", &mut warnings)?;
        }
        if let Some(bytes) = self.invalid_bytes {
            sink.text("raw_data_base64", &base64(bytes))?;
        }
        Ok(())
    }
}

impl Http<'_> {
    fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if self.url.is_some() || self.referrer.is_some() || self.user_agent.is_some() {
            sink.begin("http_request")?;
            optional(sink, "http_method", self.known_method())?;
            if let Some(url) = &self.url {
                url.write(sink)?;
            }
            optional(sink, "version", self.version.as_deref())?;
            optional(sink, "referrer", self.referrer.as_deref())?;
            optional(sink, "user_agent", self.user_agent.as_deref())?;
            sink.end()?;
        }
        sink.begin("http_response")?;
        sink.int("code", self.status.into())?;
        sink.int("body_length", self.body_length)?;
        sink.end()
    }
}

impl Url<'_> {
    fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.begin("url")?;
        optional(sink, "url_string", self.full.as_deref())?;
        optional(sink, "scheme", self.scheme)?;
        optional(sink, "hostname", self.hostname)?;
        if let Some(port) = self.port {
            sink.int("port", port.into())?;
        }
        optional(sink, "path", self.path.as_deref())?;
        optional(sink, "query_string", self.query.as_deref())?;
        sink.end()
    }
}

/// Tabs are common in logs and harmless. The second range, C1, holds a terminal escape
/// of its own: U+009B means the same as ESC and a bracket.
pub fn has_control(text: &str) -> bool {
    text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        || !text.is_ascii() && text.chars().any(|c| matches!(c, '\u{80}'..='\u{9f}'))
}

fn optional<S: Sink>(sink: &mut S, key: &'static str, value: Option<&str>) -> Result<(), S::Error> {
    value.map_or(Ok(()), |value| sink.text(key, value))
}

/// RFC 4648 section 4, with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let bits = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for (i, shift) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            let index = usize::try_from((bits >> shift) & 63).unwrap_or(0);
            let letter = ALPHABET.get(index).copied().unwrap_or(b'=');
            out.push(if i <= chunk.len() { char::from(letter) } else { '=' });
        }
    }
    out
}
