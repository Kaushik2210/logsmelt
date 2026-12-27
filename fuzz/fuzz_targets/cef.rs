//! Any values, escaped the way the CEF standard asks for, must come back unchanged
//! and must not reach into another field.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Format, Line, Options, Outcome, parse_line};
use serde_json::Value;
use std::collections::BTreeMap;

/// Pages 8 and 9 of the standard.
fn header(text: &str) -> String {
    text.replace('\\', r"\\").replace('|', r"\|")
}

fn escape(text: &str) -> String {
    text.replace('\\', r"\\").replace('=', r"\=").replace('\n', r"\n").replace('\r', r"\r")
}

fuzz_target!(|input: (&str, &str, Vec<(&str, &str)>, &str)| {
    let (product, name, values, user) = input;
    let (product, name) = (product.replace('\n', " "), name.replace('\n', " "));
    let mut expected: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut pairs = String::new();
    for (key, value) in values {
        // The x keeps these apart from the keys below.
        let key: String = std::iter::once('x').chain(key.chars().filter(char::is_ascii_alphanumeric)).collect();
        pairs.push_str(&format!("{key}={} ", escape(value)));
        expected.entry(key).or_default().push(value);
    }
    let repeated = expected.values().any(|values| values.len() > 1);
    let text = format!(
        "<134>Dec 25 10:00:00 fw1 CEF:0|v|{}|1|2|{}|5|suser={} {pairs}src=203.0.113.9 dst=192.0.2.1 dpt=22",
        header(&product),
        header(&name),
        escape(user),
    );
    let line = Line::new(text.as_bytes());
    let options = Options { format: Some(Format::Cef), max_fields: usize::MAX, ..Options::new(0) };
    let Outcome::Event(event) = parse_line(&line, &options) else { panic!("{text:?}") };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let value: Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(value["src_endpoint"], serde_json::json!({"ip": "203.0.113.9"}));
    assert_eq!(value["dst_endpoint"], serde_json::json!({"ip": "192.0.2.1", "port": 22}));
    assert_eq!(value["device"]["hostname"], "fw1");
    assert_eq!(value["message"], name);
    assert_eq!(value["metadata"]["product"]["name"], if product.is_empty() { "unknown" } else { &product });
    assert_eq!(value["actor"]["user"]["name"].as_str(), Some(user).filter(|user| !user.is_empty()));
    let extension = &value["unmapped"]["extension"];
    for (key, values) in &expected {
        match values.as_slice() {
            [one] => assert_eq!(extension[key], *one),
            many => assert_eq!(extension[key], serde_json::json!(many)),
        }
    }
    let found = value["unmapped"]["parse_warnings"].to_string();
    assert_eq!(found.contains("ambiguous_fields"), repeated);
    assert!(!found.contains("unescaped_equals") && !found.contains("undecoded_escape"));
});
