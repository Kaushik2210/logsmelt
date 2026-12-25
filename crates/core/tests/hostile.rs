//! Input written to break the parser rather than to be read by it.
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Outcome, Reason, parse_line};
use std::time::Instant;

const HEAD: &str = "Dec 25 10:00:00 web1 sshd[1]: ";

#[test]
fn control_characters_never_reach_the_output_raw() {
    let line = format!("{HEAD}Failed password for a\u{1b}[31m\u{7f}\u{9b}2J\u{2028}\0b from 203.0.113.9 port 1 ssh2");
    let decoded = Line::new(line.as_bytes());
    let Outcome::Event(event) = parse_line(&decoded, &options()) else { panic!() };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let json = String::from_utf8(out).unwrap();
    assert!(!json.chars().any(|c| c.is_control() || c == '\u{2028}'), "{json}");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["raw_data"], line);
    assert_eq!(value["unmapped"]["parse_warnings"][0], "control_characters");
}

#[test]
fn invalid_utf8_keeps_the_exact_bytes() {
    let mut line = HEAD.as_bytes().to_vec();
    line.extend_from_slice(b"Invalid user \xff\xfe from 203.0.113.9 port 1");
    let e = event_with(&line, &options());
    assert_eq!(e["user"]["name"], "\u{fffd}\u{fffd}");
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["unmapped"]["parse_warnings"][0], "invalid_utf8");
    // Expected value from Python's base64.b64encode.
    assert_eq!(
        e["unmapped"]["raw_data_base64"],
        "RGVjIDI1IDEwOjAwOjAwIHdlYjEgc3NoZFsxXTogSW52YWxpZCB1c2VyIP/+IGZyb20gMjAzLjAuMTEzLjkgcG9ydCAx"
    );
}

#[test]
fn an_embedded_newline_is_refused() {
    let line = format!(
        "{HEAD}Invalid user a from 203.0.113.9 port 1\n{HEAD}Accepted password for root from 10.0.0.1 port 1 ssh2"
    );
    assert_eq!(reason_with(line.as_bytes(), &options()), Reason::EmbeddedNewline);
    // One line ending is just the end of the line.
    let one = format!("{HEAD}Invalid user a from 203.0.113.9 port 1\r\n");
    assert_eq!(event(&one)["raw_data"], one.trim_end());
}

#[test]
fn every_prefix_of_a_line_is_handled() {
    let line = format!("<38>{HEAD}Accepted publickey for é from 2001:db8::1 port 1 ssh2: RSA SHA256:x").into_bytes();
    for end in 0..=line.len() {
        for options in [options(), authlog()] {
            let _ = parse_line(&Line::new(&line[..end]), &options);
        }
    }
}

/// Doubling hostile input must not take anywhere near four times as long.
#[test]
fn time_grows_linearly_with_line_length() {
    let shapes: [(&str, &str); 9] = [
        ("Failed password for ", " from 1.1.1.1 port 1"),
        ("Failed password for ", " from "),
        ("Invalid user ", " from 1.1.1.1"),
        ("User ", " from a"),
        ("Disconnecting user ", " 1.1.1.1 port 1: "),
        ("Connection closed by user ", " 1.1.1.1 port 1"),
        ("PAM: x for ", " from a%"),
        ("pam_unix(sshd:auth): authentication failure; logname=", " uid= rhost="),
        ("message repeated 1 times: [ User ", " not allowed because "),
    ];
    for (start, unit) in shapes {
        let measure = |repeats: usize| {
            let line = format!("{HEAD}{start}{}", unit.repeat(repeats));
            let decoded = Line::new(line.as_bytes());
            (0..5)
                .map(|_| {
                    let begin = Instant::now();
                    std::hint::black_box(parse_line(&decoded, &options()));
                    begin.elapsed().as_secs_f64()
                })
                .fold(f64::MAX, f64::min)
        };
        let (small, large) = (measure(4_000), measure(32_000));
        // 8 times the input: linear is 8, quadratic is 64.
        assert!(large < small * 30.0 + 0.0005, "{start:?}: {small} s then {large} s");
    }
}

#[test]
fn access_logs_take_linear_time() {
    let start = "203.0.113.9 - ";
    let begun = "203.0.113.9 - - [10/Oct/2000:13:55:36 -0700] \"";
    let shapes = [
        (start, "] \""),
        (start, " [10/Oct/2000:13:55:36 -0700] \""),
        (start, " ["),
        (begun, "\\\\"),
        (begun, "\\x41"),
        (begun, "?://@"),
        (&format!("{begun}GET http://"), "a:"),
        (&format!("{begun}GET http://"), "@["),
        (&format!("{begun}GET / HTTP/1.1\" 200 5 "), "\"\" "),
    ];
    for (start, unit) in shapes {
        let measure = |repeats: usize| {
            let line = format!("{start}{}\" 200 5", unit.repeat(repeats));
            let decoded = Line::new(line.as_bytes());
            (0..5)
                .map(|_| {
                    let begin = Instant::now();
                    std::hint::black_box(parse_line(&decoded, &options()));
                    begin.elapsed().as_secs_f64()
                })
                .fold(f64::MAX, f64::min)
        };
        let (small, large) = (measure(4_000), measure(32_000));
        assert!(large < small * 30.0 + 0.0005, "{unit:?}: {small} s then {large} s");
    }
}

#[test]
fn structured_data_takes_linear_time() {
    let shapes = [
        ("", "[a@1]"),
        ("", "[a@1 x=\"1\"]"),
        ("[a@1", " x=\"1\""),
        ("[a@1 x=\"", "\\\\"),
        ("[a@1 x=\"", "]"),
        ("[", "x"),
        ("[a@1 x=\"1\"] ", "[a@1 "),
    ];
    for (start, unit) in shapes {
        let measure = |repeats: usize| {
            let line = format!("<34>1 - - - - - {start}{}", unit.repeat(repeats));
            let decoded = Line::new(line.as_bytes());
            (0..5)
                .map(|_| {
                    let begin = Instant::now();
                    std::hint::black_box(parse_line(&decoded, &Options { max_fields: usize::MAX, ..options() }));
                    begin.elapsed().as_secs_f64()
                })
                .fold(f64::MAX, f64::min)
        };
        let (small, large) = (measure(4_000), measure(32_000));
        assert!(large < small * 30.0 + 0.0005, "{start:?} {unit:?}: {small} s then {large} s");
    }
}

#[test]
fn every_prefix_of_an_rfc5424_line_is_handled() {
    let line = "<38>1 2026-12-25T10:00:00.5+01:00 h\u{e9} app 7 ID [a@1 x=\"\\\"\u{e9}\" x=\"2\"][b] \u{feff}m\u{e9}"
        .as_bytes();
    for end in 0..=line.len() {
        for format in [None, Some(Format::Syslog3164), Some(Format::Syslog5424)] {
            let _ = parse_line(&Line::new(&line[..end]), &Options { format, ..options() });
        }
    }
}

#[test]
fn names_from_the_log_are_escaped_in_json() {
    let line = "<34>1 - - - - - [a\u{1b}\\\u{2028} \u{7}\\=\"v\"] m";
    let decoded = Line::new(line.as_bytes());
    let Outcome::Event(event) = parse_line(&decoded, &options()) else { panic!() };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let json = String::from_utf8(out).unwrap();
    assert!(!json.chars().any(|c| c.is_control() || c == '\u{2028}'), "{json}");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["unmapped"]["structured_data"]["a\u{1b}\\\u{2028}"]["\u{7}\\"], "v");
}
