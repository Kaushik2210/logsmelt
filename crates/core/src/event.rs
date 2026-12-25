use crate::json::JsonSink;
use crate::rfc5424::StructuredData;
use crate::scan::is_ip;
use crate::sink::Sink;
use crate::time::EventTime;

pub const OCSF_VERSION: &str = "1.10.0";

/// The OCSF classes the parsers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Base,
    Authentication,
    SshActivity,
}

impl Class {
    pub fn uid(self) -> i64 {
        match self {
            Class::Base => 0,
            Class::Authentication => 3002,
            Class::SshActivity => 4007,
        }
    }

    pub fn category_uid(self) -> i64 {
        match self {
            Class::Base => 0,
            Class::Authentication => 3,
            Class::SshActivity => 4,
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
}

impl Warnings {
    pub fn names(self) -> impl Iterator<Item = &'static str> + Clone {
        [
            self.ambiguous_fields.then_some("ambiguous_fields"),
            self.invalid_utf8.then_some("invalid_utf8"),
            self.control_characters.then_some("control_characters"),
            self.nonstandard_header.then_some("nonstandard_header"),
            self.malformed_structured_data.then_some("malformed_structured_data"),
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
    pub code: &'static str,
    pub product: &'a str,
    pub time: EventTime<'a>,
    pub severity_id: i64,
    pub facility: Option<u8>,
    pub status: Option<Status<'a>>,
    pub status_code: Option<&'a str>,
    pub status_detail: Option<&'a str>,
    pub message: &'a str,
    pub raw: &'a str,
    pub invalid_bytes: Option<&'a [u8]>,
    pub host: Option<&'a str>,
    pub program: Option<&'a str>,
    pub pid: Option<&'a str>,
    pub user: User<'a>,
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
    /// Version of the syslog protocol, if the line says so.
    pub log_version: Option<&'static str>,
    pub warnings: Warnings,
}

impl<'a> Event<'a> {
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
            host => Endpoint { hostname: host, ..Endpoint::default() },
        }
    }

    /// Where the connection went: the host that wrote the log, for classes that describe a connection to it.
    pub fn destination(&self) -> Endpoint<'a> {
        match self.class {
            Class::Base => self.dst,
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
        optional(sink, "status_code", self.status_code)?;
        optional(sink, "status_detail", self.status_detail)?;
        if let Some(count) = self.count {
            sink.int("count", count.into())?;
        }
        sink.text("message", self.message)?;
        self.write_metadata(sink)?;
        let device = self.device();
        if !device.is_empty() {
            sink.begin("device")?;
            optional(sink, "hostname", device.hostname)?;
            optional(sink, "ip", device.ip)?;
            sink.int("type_id", 0)?;
            sink.end()?;
        }
        if self.actor != User::default() {
            sink.begin("actor")?;
            self.actor.write("user", sink)?;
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
        sink.text("raw_data", self.raw)?;
        sink.begin("unmapped")?;
        self.write_unmapped(sink)?;
        sink.end()
    }

    fn write_metadata<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.begin("metadata")?;
        sink.text("version", OCSF_VERSION)?;
        if self.host.is_some() || self.actor != User::default() {
            // The profile that `device`, and `actor` on SSH events, belong to.
            sink.list("profiles", &mut ["host"].into_iter())?;
        }
        sink.begin("product")?;
        sink.text("name", self.product)?;
        sink.end()?;
        sink.text("event_code", self.code)?;
        sink.text("log_format", "syslog")?;
        optional(sink, "log_version", self.log_version)?;
        optional(sink, "log_provider", self.program)?;
        if let (Some(facility), Some(name)) = (self.facility, self.facility_name()) {
            sink.int("log_facility_id", facility.into())?;
            sink.text("log_facility", name)?;
        }
        optional(sink, "original_time", self.time.original)?;
        sink.end()
    }

    fn write_unmapped<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        optional(sink, "pid", self.pid)?;
        for (key, value) in &self.extra {
            sink.text(*key, value)?;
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
