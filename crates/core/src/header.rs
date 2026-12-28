//! The part of a syslog file line before the message.
use crate::Options;
use crate::Reason;
use crate::scan::{is_host_name, is_ip, is_number, token};
use crate::time::{EventTime, Stamp};
use crate::wrapped;

#[derive(Debug, Default)]
pub struct Header<'a> {
    pub priority: Option<u8>,
    /// None if the line has no usable time.
    pub stamp: Option<Stamp<'a>>,
    pub host: Option<&'a str>,
    pub program: Option<&'a str>,
    pub pid: Option<&'a str>,
    pub message: &'a str,
}

impl<'a> Header<'a> {
    pub fn time(&self, options: &Options) -> Option<EventTime<'a>> {
        self.stamp.as_ref().map_or_else(|| Some(EventTime::missing(options)), |stamp| stamp.resolve(options))
    }

    /// With a priority there is no doubt. Without one, the traditional timestamp,
    /// a host and a `tag:` are needed. Many applications start their lines with an
    /// ISO time, a level and a `name:`, so there the tag must be a program that only
    /// a system log has. A few such lines are enough to recognise a whole file.
    pub fn is_clearly_rfc3164(&self) -> bool {
        let traditional = self.stamp.as_ref().is_some_and(|stamp| !stamp.has_zone());
        let host = self.host.is_some_and(|host| is_host_name(host) || is_ip(host));
        self.priority.is_some() || (host && ((traditional && self.program.is_some()) || self.is_from_the_system()))
    }

    /// Fits in a syslog file that other lines have identified. With an ISO time it
    /// must not look like an application's own log.
    pub fn could_be_rfc3164(&self) -> bool {
        let iso = self.stamp.as_ref().is_some_and(Stamp::has_zone);
        self.priority.is_some() || !iso || (self.program.is_some() && self.host.is_some_and(|host| !is_level(host)))
    }

    fn is_from_the_system(&self) -> bool {
        self.stamp.as_ref().is_some_and(Stamp::is_rsyslog_file_format)
            && !self.host.is_some_and(is_level)
            && match self.program {
                Some("kernel") => self.pid.is_none(),
                Some("systemd" | "CRON") => self.pid.is_some(),
                Some("rsyslogd") => true,
                _ => false,
            }
    }
}

/// A log level where a syslog line has its host.
fn is_level(word: &str) -> bool {
    const LEVELS: [&str; 14] = [
        "trace", "debug", "info", "notice", "warn", "warning", "err", "error", "crit", "critical", "alert", "emerg",
        "fatal", "panic",
    ];
    LEVELS.iter().any(|level| word.eq_ignore_ascii_case(level))
}

pub fn parse(text: &str) -> Option<Header<'_>> {
    let (priority, rest) = priority(text)?;
    let (stamp, rest) = Stamp::take(rest)?;
    let stamp = Some(stamp);
    let rest = rest.strip_prefix(' ')?;
    // CEF and LEEF are messages without a tag, though their first word may look like one.
    if wrapped::starts(rest).is_some() {
        return Some(Header { priority, stamp, message: rest, ..Header::default() });
    }
    let (first, after) = token(rest);
    if first.is_empty() || first.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    // Some setups leave the host out, so the first word is already the tag.
    if let Some((program, pid)) = tag(first) {
        return Some(Header { priority, stamp, host: None, program: Some(program), pid, message: after });
    }
    if wrapped::starts(after).is_some() {
        return Some(Header { priority, stamp, host: Some(first), message: after, ..Header::default() });
    }
    let (second, message) = token(after);
    Some(match tag(second) {
        Some((program, pid)) => Header { priority, stamp, host: Some(first), program: Some(program), pid, message },
        None => Header { priority, stamp, host: Some(first), program: None, pid: None, message: after },
    })
}

/// Says why `parse` returned nothing.
pub fn failure(text: &str) -> Reason {
    let after = priority(text).map_or(text, |(_, rest)| rest);
    if Stamp::looks_like_one(after) { Reason::BadTimestamp } else { Reason::MissingHeader }
}

/// RFC 3164 section 4.3.2: a line with a priority but no valid time is all content.
pub fn content_only(text: &str) -> Option<Header<'_>> {
    let (priority, message) = priority(text)?;
    priority.is_some().then_some(Header { priority, message, ..Header::default() })
}

/// `<PRI>` is optional because rsyslog's file format leaves it out.
pub fn priority(text: &str) -> Option<(Option<u8>, &str)> {
    let Some(rest) = text.strip_prefix('<') else {
        return Some((None, text));
    };
    let (digits, rest) = rest.split_once('>')?;
    // Leading zeros are not allowed (RFC 3164 section 4.1.1, RFC 5424 section 6.2.1).
    if digits.len() > 3 || !is_number(digits) || (digits.starts_with('0') && digits != "0") {
        return None;
    }
    let value: u8 = digits.parse().ok()?;
    (value <= 191).then_some((Some(value), rest))
}

/// `program:` or `program[pid]:`
fn tag(word: &str) -> Option<(&str, Option<&str>)> {
    let word = word.strip_suffix(':')?;
    let (program, pid) = match word.strip_suffix(']').and_then(|w| w.rsplit_once('[')) {
        Some((program, pid)) if is_number(pid) => (program, Some(pid)),
        _ => (word, None),
    };
    (!program.is_empty()).then_some((program, pid))
}
