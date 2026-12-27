//! Any values without the separator must come back unchanged and must not reach into
//! another attribute. Any date pattern must be safe to read.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Format, Line, Options, Outcome, parse_line};
use serde_json::Value;
use std::collections::BTreeMap;

fuzz_target!(|input: (char, &str, Vec<(&str, &str)>, &str, &str, &str)| {
    let (separator, product, values, user, time, pattern) = input;
    // Line ends split a file before this parser sees it, and `=` separates keys.
    if matches!(separator, '\n' | '\r' | '=') || separator.is_ascii_alphanumeric() || "._: ".contains(separator) {
        return;
    }
    let clean = |text: &str| text.replace([separator, '\n', '\r'], "_");
    let product = product.replace(['|', '\n'], "_");
    let mut expected: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pairs = String::new();
    for (key, value) in values {
        // The x keeps these apart from the keys below.
        let key: String = std::iter::once('x').chain(key.chars().filter(char::is_ascii_alphanumeric)).collect();
        pairs.push_str(&format!("{key}={}{separator}", clean(value)));
        expected.entry(key).or_default().push(clean(value));
    }
    let repeated = expected.values().any(|values| values.len() > 1);
    let (user, time, pattern) = (clean(user), clean(time), clean(pattern));
    let text = format!(
        "<134>Dec 25 10:00:00 fw1 LEEF:2.0|v|{product}|1|id|{separator}|usrName={user}{separator}{pairs}\
         devTime={time}{separator}devTimeFormat={pattern}{separator}\
         src=203.0.113.9{separator}dst=192.0.2.1{separator}dstPort=22",
    );
    let line = Line::new(text.as_bytes());
    let options = Options { format: Some(Format::Leef), max_fields: usize::MAX, ..Options::new(0) };
    let Outcome::Event(event) = parse_line(&line, &options) else { panic!("{text:?}") };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let value: Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(value["src_endpoint"], serde_json::json!({"ip": "203.0.113.9"}));
    assert_eq!(value["dst_endpoint"], serde_json::json!({"ip": "192.0.2.1", "port": 22}));
    assert_eq!(value["device"]["hostname"], "fw1");
    assert_eq!(value["metadata"]["product"]["name"], if product.is_empty() { "unknown" } else { &product });
    assert_eq!(value["actor"]["user"]["name"].as_str(), Some(user.as_str()).filter(|user| !user.is_empty()));
    let attributes = &value["unmapped"]["attributes"];
    for (key, values) in &expected {
        match values.as_slice() {
            [one] => assert_eq!(attributes[key], *one),
            many => assert_eq!(attributes[key], serde_json::json!(many)),
        }
    }
    // The time is either used or kept with a warning, never dropped.
    let found = value["unmapped"]["parse_warnings"].to_string();
    let unread = attributes["devTime"].as_str().is_some_and(|time| !time.is_empty());
    assert_eq!(found.contains("unreadable_time"), unread);
    assert!(unread || time.is_empty() || value["metadata"]["original_time"] == time);
    assert_eq!(found.contains("ambiguous_fields"), repeated);
    assert!(!found.contains("unclear_separator"));
});
