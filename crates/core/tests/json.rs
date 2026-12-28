//! JSON by RFC 8259, seen through the fields of a CloudTrail record.
mod common;
use common::{event_with, options, reason_with};
use logsmelt_core::{Format, Options, Reason};
use serde_json::{Value, json};

fn cloudtrail() -> Options {
    Options { format: Some(Format::CloudTrail), ..options() }
}

fn line(value: &str) -> String {
    format!(r#"{{"eventVersion":"1.11","eventTime":"2026-12-25T10:00:00Z","x":{value}}}"#)
}

/// How `"x": value` comes out.
fn read(value: &str) -> Value {
    event_with(line(value).as_bytes(), &cloudtrail())["unmapped"]["record"]["x"].clone()
}

fn reason(value: &str) -> Reason {
    reason_with(line(value).as_bytes(), &cloudtrail())
}

#[test]
fn values_come_out_as_they_went_in() {
    for value in [
        r#""""#,
        r#""a\"b\\c\/d\b\f\n\r\t\u0041\u00e9""#,
        r#""\ud83d\ude00 é 😀 \u2028""#,
        "0",
        "-0.5",
        "1e3",
        "1E+3",
        "12.5e-2",
        "9223372036854775807",
        "true",
        "false",
        "null",
        "[]",
        "{}",
        "[ 1 , [ ] , { } , [ { \"a\" : [ null ] } ] ]",
        "{ \"b\" : { \"a\" : 1 } , \"\" : \"\" }",
    ] {
        assert_eq!(read(value), serde_json::from_str::<Value>(value).unwrap(), "{value}");
    }
}

#[test]
fn what_is_not_json_is_refused() {
    for value in [
        "",
        "01",
        "-",
        "+1",
        "1.",
        ".5",
        "1e",
        "1e+",
        "0x1",
        "NaN",
        "Infinity",
        "True",
        "nul",
        "nulll",
        "'a'",
        "\"a",
        "\"\\x41\"",
        "\"\\u12\"",
        "\"\\u+123\"",
        "\"\\\"",
        "\"\t\"",
        "\"\u{1b}\"",
        "[1,]",
        "[,1]",
        "[1 2]",
        "[1",
        "[1}",
        "{\"a\"}",
        "{\"a\":}",
        "{\"a\":1,}",
        "{a:1}",
        "{1:1}",
        "{\"a\" 1}",
        "{\"a\":1 \"b\":2}",
        "1}, {\"y\":1",
        "1 // comment",
        "\u{a0}1",
    ] {
        assert_eq!(reason(value), Reason::MalformedJson, "{value}");
    }
    let doubled = format!("{} {}", line("1"), line("1"));
    assert_eq!(reason_with(doubled.as_bytes(), &cloudtrail()), Reason::MalformedJson);
}

#[test]
fn a_name_may_occur_once_per_object() {
    // RFC 8259 section 4: with repeated names, "the behavior of software that receives such an object is
    // unpredictable". One reader would report the first address and another the second.
    assert_eq!(reason(r#"1,"x":2"#), Reason::DuplicateNames);
    assert_eq!(reason(r#"1,"\u0078":2"#), Reason::DuplicateNames);
    assert_eq!(reason(r#"[{"a":{"b":1,"c":1,"b":1}}]"#), Reason::DuplicateNames);
    assert_eq!(read(r#"{"a":{"a":1},"b":{"a":1},"A":1}"#), json!({"a": {"a": 1}, "b": {"a": 1}, "A": 1}));
}

#[test]
fn half_a_surrogate_pair_stays_as_written() {
    // RFC 8259 section 8.2. Such a string cannot be encoded, so other programs would fail on it later.
    for half in [r"\ud83d", r"\ude00", r"\ud83d\u0041", r"\ud83dx", r"\ude00\ud83d"] {
        let event = event_with(line(&format!("\"a{half}\\n\"")).as_bytes(), &cloudtrail());
        assert_eq!(event["unmapped"]["record"]["x"], format!("a{half}\\n"), "{half}");
        assert_eq!(event["unmapped"]["parse_warnings"], json!(["undecoded_escape"]), "{half}");
    }
}

#[test]
fn numbers_are_never_rounded() {
    let text = |value: &str| {
        let line = line(value);
        let mut out = Vec::new();
        let decoded = logsmelt_core::Line::new(line.as_bytes());
        let logsmelt_core::Outcome::Event(event) = logsmelt_core::parse_line(&decoded, &cloudtrail()) else {
            panic!("{value}")
        };
        event.write_unmapped_json(&mut out);
        String::from_utf8(out).unwrap()
    };
    assert_eq!(
        text("0.1000000000000000055511151231257827"),
        r#"{"record":{"x":0.1000000000000000055511151231257827}}"#
    );
    assert_eq!(text("123456789012345678901234567890"), r#"{"record":{"x":123456789012345678901234567890}}"#);
    // Python refuses integers of more than 4300 digits, and others have no room for this exponent.
    let long = "9".repeat(5000);
    assert_eq!(text(&long), format!(r#"{{"record":{{"x":"{long}"}}}}"#));
    assert_eq!(text("-0"), r#"{"record":{"x":-0}}"#);
    assert_eq!(text("1e999"), r#"{"record":{"x":"1e999"}}"#);
}

#[test]
fn nesting_and_fields_are_limited() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let limited = |value: &str, options: Options| reason_with(line(value).as_bytes(), &options);
    // The record itself is the first level.
    assert_eq!(read(&nested(31)), serde_json::from_str::<Value>(&nested(31)).unwrap());
    assert_eq!(reason(&nested(32)), Reason::TooDeep);
    assert_eq!(reason(&"{\"a\":".repeat(200_000)), Reason::TooDeep);
    assert_eq!(limited("[]", Options { max_depth: 1, ..cloudtrail() }), Reason::TooDeep);
    // Two names of the record's own, and x.
    assert_eq!(limited(r#"{"a":1}"#, Options { max_fields: 3, ..cloudtrail() }), Reason::TooManyFields);
    event_with(line(r#"{"a":1}"#).as_bytes(), &Options { max_fields: 4, ..cloudtrail() });
}

#[test]
fn a_deep_record_needs_no_stack_if_the_limit_allows_it() {
    let depth = 200_000;
    let line = line(&format!("{}{}", "[".repeat(depth), "]".repeat(depth)));
    let decoded = logsmelt_core::Line::new(line.as_bytes());
    let options = Options { max_depth: usize::MAX, ..cloudtrail() };
    let logsmelt_core::Outcome::Event(event) = logsmelt_core::parse_line(&decoded, &options) else { panic!() };
    let mut out = Vec::new();
    event.write_json(&mut out);
    assert!(out.len() > 4 * depth);
}

#[test]
fn text_from_the_log_cannot_break_a_line() {
    let event = event_with(line("\"\\n\\u0085\u{7f}\u{85}\u{2028}\"").as_bytes(), &cloudtrail());
    assert_eq!(event["unmapped"]["record"]["x"], "\n\u{85}\u{7f}\u{85}\u{2028}");
    // Names from the log stay in an object of their own.
    let forged = event_with(line(r#"1,"parse_warnings":[],"raw_data_base64":"eA==""#).as_bytes(), &cloudtrail());
    assert_eq!(forged["unmapped"].as_object().unwrap().keys().collect::<Vec<_>>(), ["record"]);
}

#[test]
fn control_characters_are_flagged_however_they_are_written() {
    let warnings = |value: &str| {
        let event = event_with(line(value).as_bytes(), &cloudtrail());
        event["unmapped"].get("parse_warnings").cloned().unwrap_or(json!([]))
    };
    for value in ["\"\\u001b\"", "\"\\u007f\"", "\"\u{7f}\"", "\"\\u0080\"", "\"\u{80}\"", "\"\u{9f}\""] {
        assert_eq!(warnings(value), json!(["control_characters"]), "{value}");
    }
    for value in ["\"\\t\\r\\n\"", "\"\u{a0}é\"", "\"\\u00a0\""] {
        assert_eq!(warnings(value), json!([]), "{value}");
    }
}
