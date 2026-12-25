//! Small text helpers shared by the message parsers. All run in linear time.
use std::net::IpAddr;

/// Splits off everything up to the first space.
pub fn token(text: &str) -> (&str, &str) {
    text.split_once(' ').unwrap_or((text, ""))
}

pub fn is_ip(text: &str) -> bool {
    // Callers try this at many positions, so a long tail must cost nothing.
    // 45 characters is the longest address, plus a 15 character interface name.
    if text.len() > 61 {
        return false;
    }
    // A link-local IPv6 address may carry its interface: fe80::1%eth0.
    let address = match text.split_once('%') {
        Some((address, zone)) if address.contains(':') && !zone.is_empty() => address,
        Some(_) => return false,
        None => text,
    };
    address.parse::<IpAddr>().is_ok()
}

pub fn port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// Letters, digits and `.-_:` only, so it cannot hide other fields.
pub fn is_host_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Finds the last `separator` whose right side `accept`s, and returns the text
/// before it with the accepted value. The right side is what the logging program
/// wrote last, so text an attacker placed earlier in the line cannot win.
pub fn last_split<'a, T>(
    text: &'a str,
    separator: &str,
    mut accept: impl FnMut(&'a str) -> Option<T>,
) -> Option<(&'a str, T)> {
    let mut end = text.len();
    loop {
        let at = text.get(..end)?.rfind(separator)?;
        let right = text.get(at.checked_add(separator.len())?..)?;
        if let Some(value) = accept(right) {
            return Some((text.get(..at)?, value));
        }
        // Keep the separator's first byte in reach: " from from " overlaps.
        end = at.checked_add(separator.len())?.checked_sub(1)?;
        if end == 0 {
            return None;
        }
    }
}
