#![allow(dead_code)]
use logsmelt_core::{Format, Line, Options, Outcome, Reason, parse_line};
use serde_json::Value;

/// 2026-12-25T12:00:00Z
pub const NOW_MS: i64 = 1_798_200_000_000;

pub fn options() -> Options {
    Options::new(NOW_MS)
}

pub fn event_with(line: &[u8], options: &Options) -> Value {
    let decoded = Line::new(line);
    match parse_line(&decoded, options) {
        Outcome::Event(event) => {
            let mut out = Vec::new();
            event.write_json(&mut out);
            serde_json::from_slice(&out).expect("output must be valid JSON")
        }
        Outcome::Error(error) => panic!("expected an event, got {error:?}"),
    }
}

pub fn event(line: &str) -> Value {
    event_with(line.as_bytes(), &options())
}

/// An sshd line around `message`, as rsyslog writes it on Debian 12.
pub fn sshd(message: &str) -> Value {
    event(&format!("2026-12-25T10:00:00.123456+00:00 web1 sshd[4242]: {message}"))
}

pub fn process(program: &str, message: &str) -> Value {
    event(&format!("2026-12-25T10:00:00+00:00 web1 {program}: {message}"))
}

pub fn reason_with(line: &[u8], options: &Options) -> Reason {
    match parse_line(&Line::new(line), options) {
        Outcome::Error(error) => error.reason,
        Outcome::Event(event) => panic!("expected an error, got {event:?}"),
    }
}

pub fn authlog() -> Options {
    Options { format: Some(Format::AuthLog), ..options() }
}
