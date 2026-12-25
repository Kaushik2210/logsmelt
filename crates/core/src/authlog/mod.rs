//! sshd, PAM, sudo and su messages, whichever syslog header they came with.
mod pam;
mod sshd;
mod su;
mod sudo;

use crate::event::{Class, Endpoint, Event, User, Warnings};
use crate::header::Header;
use crate::line::Line;
use crate::rfc5424::StructuredData;
use crate::scan::is_number;
use crate::time::EventTime;

/// True when the program or the message is one this module understands.
pub fn recognises(header: &Header<'_>) -> bool {
    matches!(header.program, Some("sshd" | "sshd-session" | "sshd-auth" | "sudo" | "su" | "runuser"))
        || pam::Prefix::take(header.message).is_some()
}

pub fn parse<'a>(line: &'a Line<'a>, header: &Header<'a>, time: EventTime<'a>) -> Event<'a> {
    // rsyslog's RFC 5424 output keeps the space that followed "sshd:".
    let (count, message) = repeated(header.message.strip_prefix(' ').unwrap_or(header.message));
    let mut event = Event {
        class: Class::Base,
        activity_id: 0,
        code: "unrecognized",
        product: header.program.unwrap_or("syslog"),
        time,
        severity_id: header.priority.map_or(0, severity),
        facility: header.priority.map(|p| p >> 3),
        status: None,
        status_code: None,
        status_detail: None,
        message: header.message,
        raw: line.text(),
        invalid_bytes: line.invalid_bytes(),
        host: header.host,
        program: header.program,
        pid: header.pid,
        user: User::default(),
        actor: User::default(),
        src: Endpoint::default(),
        dst: Endpoint::default(),
        service: None,
        over_ssh: false,
        switches_user: false,
        count,
        invalid_user: false,
        user_missing: false,
        extra: Vec::new(),
        structured_data: StructuredData::default(),
        log_version: None,
        warnings: Warnings {
            ambiguous_fields: false,
            invalid_utf8: line.invalid_bytes().is_some(),
            control_characters: line.text().bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f),
            ..Warnings::default()
        },
    };
    // Each parser changes the event only after the whole message has matched, so
    // anything unexpected stays a Base Event with its text intact.
    let _understood = pam::parse(message, &mut event)
        || match header.program {
            Some("sshd" | "sshd-session" | "sshd-auth") => sshd::parse(message, &mut event),
            Some("sudo") => sudo::parse(message, &mut event),
            Some("su" | "runuser") => su::parse(message, &mut event),
            _ => false,
        };
    event
}

/// rsyslog wraps repeats as `message repeated 5 times: [ original]`
/// (rsyslog runtime/ratelimit.c).
fn repeated(message: &str) -> (Option<u32>, &str) {
    let unwrap = || {
        let rest = message.trim_start().strip_prefix("message repeated ")?;
        let (count, rest) = rest.split_once(" times: [")?;
        let inner = rest.strip_suffix(']')?;
        if !is_number(count) {
            return None;
        }
        Some((count.parse().ok()?, inner.strip_prefix(' ').unwrap_or(inner)))
    };
    unwrap().map_or((None, message), |(count, inner)| (Some(count), inner))
}

/// Syslog severity (RFC 5424 table 2) to OCSF `severity_id`.
fn severity(priority: u8) -> i64 {
    match priority & 7 {
        0 => 6,     // emergency: Fatal
        1 | 2 => 5, // alert, critical: Critical
        3 => 4,     // error: High
        4 => 3,     // warning: Medium
        5 => 2,     // notice: Low
        _ => 1,     // informational, debug: Informational
    }
}

/// An address if it is one, otherwise a plain host name.
fn remote(text: &str) -> Option<Endpoint<'_>> {
    if crate::scan::is_ip(text) {
        Some(Endpoint { ip: Some(text), ..Endpoint::default() })
    } else if crate::scan::is_host_name(text) {
        Some(Endpoint { hostname: Some(text), ..Endpoint::default() })
    } else {
        None
    }
}
