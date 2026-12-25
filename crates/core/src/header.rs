//! The part of a syslog file line before the message.
use crate::Reason;
use crate::scan::{is_number, token};
use crate::time::Stamp;

#[derive(Debug)]
pub struct Header<'a> {
    pub priority: Option<u8>,
    pub stamp: Stamp<'a>,
    pub host: Option<&'a str>,
    pub program: Option<&'a str>,
    pub pid: Option<&'a str>,
    pub message: &'a str,
}

pub fn parse(text: &str) -> Option<Header<'_>> {
    let (priority, rest) = priority(text)?;
    let (stamp, rest) = Stamp::take(rest)?;
    let rest = rest.strip_prefix(' ')?;
    let (first, after) = token(rest);
    if first.is_empty() || first.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    // Some setups leave the host out, so the first word is already the tag.
    if let Some((program, pid)) = tag(first) {
        return Some(Header { priority, stamp, host: None, program: Some(program), pid, message: after });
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

/// `<PRI>` is optional because rsyslog's file format leaves it out.
fn priority(text: &str) -> Option<(Option<u8>, &str)> {
    let Some(rest) = text.strip_prefix('<') else {
        return Some((None, text));
    };
    let (digits, rest) = rest.split_once('>')?;
    if digits.len() > 3 || !is_number(digits) {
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
