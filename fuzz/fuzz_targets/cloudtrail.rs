//! Any text as a value inside a CloudTrail record. serde_json must agree on what is
//! valid JSON and on what it means, and the record's own fields must not change.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Format, Limits, Line, Options, Outcome, Reason, detect, parse_line};
use serde_json::Value;

const START: &str = r#"{"eventVersion":"1.11","eventTime":"2026-12-25T10:00:00Z","awsRegion":"r","eventSource":"s3.amazonaws.com","eventName":"GetObject","sourceIPAddress":"203.0.113.9","zzz":"#;

fuzz_target!(|data: &str| {
    let text = format!("{START}{data}}}");
    let line = Line::new(text.as_bytes());
    // serde_json gives up at 128 levels.
    let options = Options { format: Some(Format::CloudTrail), max_depth: 127, ..Options::new(1_798_200_000_000) };
    let theirs = serde_json::from_str::<Value>(&text);
    let event = match parse_line(&line, &options) {
        Outcome::Event(event) => event,
        Outcome::Error(error) => {
            // The data may close the record's value and add fields of its own.
            let fine = matches!(error.reason, Reason::DuplicateNames | Reason::TooManyFields | Reason::TooDeep);
            assert!(theirs.is_err() || fine, "refused valid JSON: {:?}", error.reason);
            return;
        }
    };
    assert_eq!(detect(&line), Some(Format::CloudTrail));
    let mut out = Vec::new();
    event.write_json(&mut out);
    assert!(!out.iter().any(|b| *b < 0x20 || *b == 0x7f));
    let ours: Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(ours["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(ours["api"]["operation"], "GetObject");
    assert_eq!(ours["raw_data"], text.as_str());
    let Ok(theirs) = theirs else {
        // It refuses numbers out of range and halves of surrogate pairs, which are kept as text here.
        let number = data.contains(['e', 'E']) || data.len() > 300;
        assert!(event.warnings.undecoded_escape || number, "accepted what is not JSON");
        return;
    };
    // Numbers of more than 40 characters become text.
    let long = data.split(|c: char| !matches!(c, '0'..='9' | '.' | '-' | '+' | 'e' | 'E')).any(|n| n.len() > 40);
    let missing = theirs["zzz"].is_null() || long;
    assert!(missing || ours["unmapped"]["record"]["zzz"] == theirs["zzz"], "another value");
    assert!(Limits::default().max_depth < 127);
});
