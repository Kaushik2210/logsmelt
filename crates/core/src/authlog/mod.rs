//! sshd, PAM, sudo, su and login messages, whichever syslog header they came with.
mod login;
mod pam;
mod sshd;
mod su;
mod sudo;

use crate::event::{Endpoint, Event};
use crate::header::Header;
use crate::line::Line;
use crate::scan::is_number;
use crate::time::EventTime;

/// True when the program or the message is one this module understands.
pub fn recognises(header: &Header<'_>) -> bool {
    matches!(header.program, Some("sshd" | "sshd-session" | "sshd-auth" | "sudo" | "su" | "runuser"))
        || pam::Prefix::take(header.message).is_some()
        || (header.program == Some("login") && login::recognises(header.message))
}

pub fn parse<'a>(line: &'a Line<'a>, header: &Header<'a>, time: EventTime<'a>) -> Event<'a> {
    // rsyslog's RFC 5424 output keeps the space that followed "sshd:".
    let (count, message) = repeated(header.message.strip_prefix(' ').unwrap_or(header.message));
    let mut event = Event {
        product: header.program.unwrap_or("syslog"),
        severity_id: header.priority.map_or(0, severity),
        facility: header.priority.map(|p| p >> 3),
        message: header.message,
        host: header.host,
        program: header.program,
        pid: header.pid,
        count,
        ..Event::new(line, time)
    };
    // Each parser changes the event only after the whole message has matched, so
    // anything unexpected stays a Base Event with its text intact.
    let _understood = pam::parse(message, &mut event)
        || match header.program {
            Some("sshd" | "sshd-session" | "sshd-auth") => sshd::parse(message, &mut event),
            Some("sudo") => sudo::parse(message, &mut event),
            Some("su" | "runuser") => su::parse(message, &mut event),
            Some("login") => login::parse(message, &mut event),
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
