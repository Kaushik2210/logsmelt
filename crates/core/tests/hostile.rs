//! Input written to break the parser rather than to be read by it.
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Outcome, Reason, parse_line};
use std::time::{Duration, Instant};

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

/// Eight times the input: linear work takes 8 times as long, quadratic 64 times.
/// Other programs can slow down any single run, so both sizes take turns and the
/// fastest run of each counts.
fn is_linear(mut run: impl FnMut(usize) -> Duration) -> bool {
    let (mut small, mut large) = (Duration::MAX, Duration::MAX);
    (0..40).any(|round| {
        small = small.min(run(4_000));
        large = large.min(run(32_000));
        round >= 4 && large < small * 30 + Duration::from_micros(500)
    })
}

fn assert_linear(line: impl Fn(usize) -> String, options: &Options) {
    let (small, large) = (line(4_000), line(32_000));
    let run = |repeats| {
        let decoded = Line::new(if repeats == 4_000 { small.as_bytes() } else { large.as_bytes() });
        let begin = Instant::now();
        std::hint::black_box(parse_line(&decoded, options));
        begin.elapsed()
    };
    assert!(is_linear(run), "not linear: {}", small.chars().take(80).collect::<String>());
}

#[test]
fn the_timing_check_notices_quadratic_work() {
    let quadratic = |repeats: usize| {
        let text = "a".repeat(repeats);
        let begin = Instant::now();
        // Reads the rest of the text again at every 64th byte.
        for at in (0..repeats).step_by(64) {
            std::hint::black_box(text[at..].bytes().filter(|b| *b == b'b').count());
        }
        begin.elapsed()
    };
    assert!(!is_linear(quadratic));
}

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
        let line = |repeats| format!("{HEAD}{start}{}", unit.repeat(repeats));
        assert_linear(line, &options());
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
        let line = |repeats| format!("{start}{}\" 200 5", unit.repeat(repeats));
        assert_linear(line, &options());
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
        let line = |repeats| format!("<34>1 - - - - - {start}{}", unit.repeat(repeats));
        assert_linear(line, &Options { max_fields: usize::MAX, ..options() });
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

#[test]
fn cef_takes_linear_time() {
    let head = "CEF:0|a|b|1|2|n|3|";
    let shapes = [
        ("CEF:0|", "\\|"),
        ("CEF:0|", "x"),
        ("CEF:0|a|b|1|2|", "CEF:0|"),
        ("Dec 25 10:00:00 h CEF:0|", "x:"),
        (head, "a=1 "),
        (head, "a="),
        (head, " "),
        (head, "="),
        (head, "\\"),
        (head, "ab"),
        (&format!("{head}a="), "a b="),
        (&format!("{head}rt="), "Dec 25 "),
    ];
    for (start, unit) in shapes {
        let line = |repeats| format!("{start}{}", unit.repeat(repeats));
        assert_linear(line, &Options { format: Some(Format::Cef), max_fields: usize::MAX, ..options() });
    }
}

#[test]
fn every_prefix_of_a_cef_line_is_handled() {
    let line = "<134>Dec 25 10:00:00 h\u{e9} CEF:0|a\\|\u{e9}|b|1|2|n|3| src=1.1.1.1 dst=::1 dpt=1 \u{e9}=1 msg=\\n\u{e9}\\ rt=Dec 25 2026 10:00:00.5 GMT+01:00 act=\u{e9}".as_bytes();
    for end in 0..=line.len() {
        for start in [0, 22] {
            for format in [None, Some(Format::Cef), Some(Format::Syslog3164)] {
                let text = line.get(start..end).unwrap_or_default();
                let _ = parse_line(&Line::new(text), &Options { format, ..options() });
            }
        }
    }
}

#[test]
fn leef_takes_linear_time() {
    let head = "LEEF:1.0|a|b|1|id|";
    let shapes = [
        ("LEEF:1.0|", "x"),
        ("LEEF:1.0|a|b|1|", "LEEF:1.0|"),
        ("Dec 25 10:00:00 h LEEF:1.0|", "x:"),
        ("LEEF:2.0|a|b|1|id|", "x"),
        ("LEEF:2.0|a|b|1|id|", "|"),
        ("LEEF:2.0|a|b|1|id|=|", "a="),
        (head, "\t"),
        (head, "a\t"),
        (head, "a=1\t"),
        (head, "="),
        (head, "#011"),
        (head, "a=#011"),
        (head, "a= b"),
        (&format!("{head}devTime=x\tdevTimeFormat="), "y"),
        (&format!("{head}devTime=x\tdevTimeFormat="), "''"),
        (&format!("{head}devTimeFormat=yyyy\tdevTime="), "1"),
        (&format!("{head}devTimeFormat=z\tdevTime="), "a"),
    ];
    for (start, unit) in shapes {
        let line = |repeats| format!("{start}{}", unit.repeat(repeats));
        assert_linear(line, &Options { format: Some(Format::Leef), max_fields: usize::MAX, ..options() });
    }
    // A pattern that keeps matching, so that all of it is read.
    for (unit, text) in [("d ", "1 "), ("dMMM", "1Jan"), ("''", "'"), ("' '", " "), ("s.", "1."), ("dd", "11")] {
        let line = |n| format!("{head}devTime={}\tdevTimeFormat={}", text.repeat(n / 2), unit.repeat(n / 2));
        assert_linear(line, &Options { format: Some(Format::Leef), ..options() });
    }
}

#[test]
fn every_prefix_of_a_leef_line_is_handled() {
    let head = "<134>Dec 25 10:00:00 h\u{e9} ";
    for body in [
        "LEEF:2.0|\u{e9}|b|1|id|xa6|src=1.1.1.1\u{a6}dst=::1\u{a6}dstPort=1\u{a6}\u{e9}=1\u{a6}\u{e9}\u{a6}devTimeFormat=d MMM yy hh:mm a 'o''' X\u{a6}devTime=25 Dec 26 10:00 AM o' +01:00",
        "LEEF:1.0|\u{e9}|b|1|id|src=1.1.1.1#011dst=::1#011\u{e9}=1#011devTime=1798192800",
        "LEEF:2.0|\u{e9}|b|1|id|\u{20ac}|a=\u{e9}\u{20ac}\u{20ac}\u{e9}=",
    ] {
        let line = format!("{head}{body}").into_bytes();
        for end in 0..=line.len() {
            for start in [0, head.len()] {
                for format in [None, Some(Format::Leef), Some(Format::Syslog3164)] {
                    let text = line.get(start..end).unwrap_or_default();
                    let _ = parse_line(&Line::new(text), &Options { format, ..options() });
                }
            }
        }
    }
}

const RECORD: &str = r#"{"eventVersion":"1.11","eventTime":"2026-12-25T10:00:00Z","#;

#[test]
fn cloudtrail_takes_linear_time() {
    let shapes = [
        ("{", "{"),
        (RECORD, "\""),
        (RECORD, "\\"),
        (RECORD, "\"\\"),
        (&format!("{RECORD}\"x\":"), "["),
        (&format!("{RECORD}\"x\":"), "{\"a\":"),
        (&format!("{RECORD}\"x\":"), "9"),
        (&format!("{RECORD}\"x\":\""), "\\u0041"),
        (&format!("{RECORD}\"x\":\""), "\\ud83d"),
        (&format!("{RECORD}\"x\":\""), "\u{e9}\\n"),
        (&format!("{RECORD}\"x\":[0"), ",[]"),
        (&format!("{RECORD}\"x\":[0"), ",\"\""),
        (&format!("{RECORD}\"x\":[0"), " "),
    ];
    let options =
        Options { format: Some(Format::CloudTrail), max_fields: usize::MAX, max_depth: usize::MAX, ..options() };
    for (start, unit) in shapes {
        // Both cut short and, where that is possible, complete.
        for end in ["", "\"}", "]}"] {
            assert_linear(|repeats| format!("{start}{}{end}", unit.repeat(repeats)), &options);
        }
    }
    let many = |member: &dyn Fn(usize) -> String| {
        let line = |n: usize| format!("{RECORD}{}}}", (0..n / 4).map(member).collect::<Vec<_>>().join(","));
        assert_linear(line, &options);
    };
    many(&|i| format!("\"{i}\":1"));
    many(&|i| format!("\"{i:08}\":{{\"a\":1}}"));
    let nested = |n: usize| format!("{RECORD}\"x\":{}1{}}}", "{\"a\":".repeat(n / 4), "}".repeat(n / 4));
    assert_linear(nested, &options);
}

#[test]
fn every_prefix_of_a_cloudtrail_record_is_handled() {
    let line = r#"{"eventVersion":"1.11","eventTime":"2026-12-25T10:00:00.5Z","awsRegion":"é","eventName":"CréateUser","eventSource":"iam.amazonaws.com","userIdentity":{"type":"IAMUser","arn":"\u00e9","sessionContext":{"sessionIssuer":{"type":"Role"}}},"sourceIPAddress":"::1","requestID":"é","requestParameters":{"userName":"\ud83d\ude00é","n":[-1.5e+3,null,true,{}]},"resources":[{"ARN":"é"}]}"#.as_bytes();
    for end in 0..=line.len() {
        for start in [0, 24] {
            for format in [None, Some(Format::CloudTrail), Some(Format::Syslog3164)] {
                let text = line.get(start..end).unwrap_or_default();
                let _ = parse_line(&Line::new(text), &Options { format, ..options() });
            }
        }
    }
}

#[test]
fn control_characters_beyond_ascii_are_flagged() {
    // U+009B starts a terminal escape sequence on its own.
    let line = format!("{HEAD}Invalid user a\u{9b}2J from 203.0.113.9 port 1");
    assert_eq!(event(&line)["unmapped"]["parse_warnings"], serde_json::json!(["control_characters"]));
    let line = format!("{HEAD}Invalid user é\u{a0} from 203.0.113.9 port 1");
    assert_eq!(event(&line)["unmapped"].get("parse_warnings"), None);
}
