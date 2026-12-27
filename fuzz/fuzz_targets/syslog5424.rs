//! Structured data built from any names and values must come back unchanged, and
//! must not reach into the message or the other fields.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Format, Line, Options, Outcome, parse_line};
use serde_json::Value;
use std::collections::BTreeMap;

/// SD-NAME (RFC 5424 section 6.3.2), made from any text.
fn name(text: &str) -> String {
    let name: String = text.chars().filter(|c| c.is_ascii_graphic() && !"=]\"".contains(*c)).take(32).collect();
    if name.is_empty() { "x".to_owned() } else { name }
}

fn escape(text: &str) -> String {
    text.replace('\\', r"\\").replace('"', r#"\""#).replace(']', r"\]")
}

fuzz_target!(|input: (Vec<(&str, Vec<(&str, &str)>)>, &str)| {
    let (elements, message) = input;
    let mut expected: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let mut data = String::new();
    for (id, params) in elements {
        let id = name(id);
        data.push_str(&format!("[{id}"));
        let element = expected.entry(id).or_default();
        for (key, value) in params {
            let (key, value) = (name(key), value.replace('\n', " "));
            data.push_str(&format!(" {key}=\"{}\"", escape(&value)));
            element.entry(key).or_default().push(value);
        }
        data.push(']');
    }
    if data.is_empty() {
        data.push('-');
    }
    let text = format!("<34>1 2026-12-25T10:00:00Z web1 app - - {data} {}.", message.replace('\n', " "));
    let line = Line::new(text.as_bytes());
    let options = Options { format: Some(Format::Syslog5424), max_fields: usize::MAX, ..Options::new(0) };
    let Outcome::Event(event) = parse_line(&line, &options) else { panic!("{text:?}") };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let value: Value = serde_json::from_slice(&out).expect("valid JSON");
    let message = message.replace('\n', " ");
    let message = message.strip_prefix('\u{feff}').unwrap_or(&message);
    // A CEF or LEEF event as the message is read further, and has a message of its own.
    if value["metadata"]["log_format"] == "syslog" {
        assert_eq!(value["message"], format!("{message}."));
    }
    assert_eq!(value["device"]["hostname"], "web1");
    let found = &value["unmapped"]["structured_data"];
    assert_eq!(found.as_object().map_or(0, |o| o.len()), expected.len());
    for (id, params) in &expected {
        assert_eq!(found[id].as_object().unwrap().len(), params.len());
        for (key, values) in params {
            match values.as_slice() {
                [one] => assert_eq!(found[id][key], one.as_str()),
                many => assert_eq!(found[id][key], serde_json::json!(many)),
            }
        }
    }
});
