//! Whatever a client sends, escaped the way httpd or nginx does it, must come back
//! unchanged and must not reach into another field.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Line, Options, Outcome, parse_line};
use serde_json::Value;

/// `ap_escape_logitem` in httpd's server/util.c.
fn httpd(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            0x08 => out.push_str(r"\b"),
            b'\n' => out.push_str(r"\n"),
            b'\r' => out.push_str(r"\r"),
            b'\t' => out.push_str(r"\t"),
            0x0b => out.push_str(r"\v"),
            b'"' | b'\\' => out.extend(['\\', char::from(byte)]),
            b' '..=b'~' => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out
}

/// `ngx_http_log_escape` in nginx's ngx_http_log_module.c.
fn nginx(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b' '..=b'~' if byte != b'"' && byte != b'\\' => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\x{byte:02X}")),
        }
    }
    out
}

fn known(value: &str) -> Option<&str> {
    (value != "-").then_some(value)
}

fuzz_target!(|input: (bool, &str, &str, &str, &str)| {
    let (is_httpd, user, target, referrer, agent) = input;
    let escape = if is_httpd { httpd } else { nginx };
    let name = if is_httpd && user.is_empty() { "\"\"".to_owned() } else { escape(user) };
    let text = format!(
        "203.0.113.9 - {name} [25/Dec/2026:10:00:00 +0000] \"GET {} HTTP/1.1\" 403 7 \"{}\" \"{}\"",
        escape(target),
        escape(referrer),
        escape(agent),
    );
    let line = Line::new(text.as_bytes());
    let Outcome::Event(event) = parse_line(&line, &Options::new(0)) else { panic!("{text:?}") };
    let mut out = Vec::new();
    event.write_json(&mut out);
    let value: Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(value["src_endpoint"], serde_json::json!({"ip": "203.0.113.9"}));
    assert_eq!(value["actor"]["user"]["name"].as_str(), known(user));
    assert_eq!(value["http_response"], serde_json::json!({"code": 403, "body_length": 7}));
    let request = &value["http_request"];
    assert_eq!(request["referrer"].as_str(), known(referrer));
    assert_eq!(request["user_agent"].as_str(), known(agent));
    if target.is_empty() {
        assert!(request["url"].is_null());
        return;
    }
    let url = &request["url"];
    if let Some(full) = url["url_string"].as_str() {
        assert_eq!(full, target);
        return;
    }
    let mut whole = url["path"].as_str().unwrap_or_default().to_owned();
    if let Some(query) = url["query_string"].as_str() {
        whole.push('?');
        whole.push_str(query);
    }
    assert_eq!(whole, target);
});
