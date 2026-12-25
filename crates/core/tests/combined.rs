//! Combined and Common Log Format, as Apache httpd 2.4 and nginx write them.
//!
//! [A] https://httpd.apache.org/docs/2.4/logs.html and mod/mod_log_config.html
//! [N] https://nginx.org/en/docs/http/ngx_http_log_module.html
//! [AS] httpd 2.4.72: ap_escape_logitem in server/util.c, mod_log_config.c, mod_ident.c
//! [NS] nginx 1.31.11: src/http/modules/ngx_http_log_module.c
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn combined() -> Options {
    Options { format: Some(Format::Combined), ..options() }
}

fn parsed(line: &str) -> Value {
    event_with(line.as_bytes(), &combined())
}

fn reason(line: &str) -> Reason {
    reason_with(line.as_bytes(), &combined())
}

fn detected(line: &str) -> Option<Format> {
    detect(&Line::new(line.as_bytes()))
}

const TIME: &str = "[10/Oct/2000:13:55:36 -0700]";

/// A line whose request, status and size are fixed.
fn from_client(client: &str) -> Value {
    parsed(&format!(r#"{client} {TIME} "GET / HTTP/1.1" 200 5 "-" "-""#))
}

fn with_request(request: &str) -> Value {
    parsed(&format!(r#"203.0.113.9 - - {TIME} "{request}" 200 5 "-" "-""#))
}

fn with_agent(agent: &str) -> Value {
    parsed(&format!(r#"203.0.113.9 - - {TIME} "GET / HTTP/1.1" 200 5 "-" "{agent}""#))
}

fn with_result(status_and_size: &str) -> Value {
    parsed(&format!(r#"203.0.113.9 - - {TIME} "GET / HTTP/1.1" {status_and_size} "-" "-""#))
}

/// [A] "Combined Log Format", the example there.
#[test]
fn apache_combined_example() {
    let line = r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#;
    let e = parsed(line);
    assert_eq!(
        e,
        json!({
            "class_uid": 4002,
            "category_uid": 4,
            "activity_id": 3,
            "type_uid": 400_203,
            "severity_id": 0,
            "time": 971_211_336_000_i64,
            "timezone_offset": -420,
            "status_id": 1,
            "status": "Success",
            "status_code": "200",
            "message": "GET /apache_pb.gif HTTP/1.0",
            "metadata": {
                "version": "1.10.0",
                "profiles": ["host"],
                "product": {"name": "web server"},
                "event_code": "http_access",
                "log_format": "combined",
                "original_time": "10/Oct/2000:13:55:36 -0700",
            },
            "actor": {"user": {"name": "frank"}},
            "src_endpoint": {"ip": "127.0.0.1"},
            "http_request": {
                "http_method": "GET",
                "url": {"path": "/apache_pb.gif"},
                "version": "1.0",
                "referrer": "http://www.example.com/start.html",
                "user_agent": "Mozilla/4.08 [en] (Win98; I ;Nav)",
            },
            "http_response": {"code": 200, "body_length": 2326},
            "raw_data": line,
            "unmapped": {},
        })
    );
    assert_eq!(detected(line), Some(Format::Combined));
}

/// [A] "Common Log Format": the same without the last two fields.
#[test]
fn apache_common_example() {
    let line = r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326"#;
    let e = parsed(line);
    assert_eq!(e["metadata"]["log_format"], "common");
    assert_eq!(e["http_response"], json!({"code": 200, "body_length": 2326}));
    assert_eq!(e["http_request"]["user_agent"], Value::Null);
    assert_eq!(detected(line), Some(Format::Combined));
}

/// [N] log_format combined: `$remote_addr - $remote_user [$time_local] ...`.
#[test]
fn nginx_client_addresses() {
    assert_eq!(from_client("2001:db8::1 - -")["src_endpoint"], json!({"ip": "2001:db8::1"}));
    // $remote_addr of a UNIX socket is "unix:".
    let e = from_client("unix: - alice");
    assert_eq!(e["src_endpoint"], Value::Null);
    assert_eq!(e["unmapped"], json!({"client": "unix:"}));
    assert_eq!(e["actor"]["user"]["name"], "alice");
}

/// [A] %h is a name when HostnameLookups is on, and %l the RFC 1413 identity.
#[test]
fn apache_host_names_and_identities() {
    let e = from_client("client.example.net joe frank");
    assert_eq!(e["src_endpoint"], json!({"hostname": "client.example.net"}));
    assert_eq!(e["unmapped"], json!({"ident": "joe"}));
    assert_eq!(e["actor"]["user"]["name"], "frank");
}

/// "-" means there is no value, everywhere ([A] and [N]).
#[test]
fn missing_values_are_left_out() {
    let e = from_client("203.0.113.9 - -");
    assert_eq!(e["actor"], Value::Null);
    assert_eq!(e["metadata"]["profiles"], Value::Null);
    assert_eq!(e["http_request"]["referrer"], Value::Null);
    assert_eq!(e["http_request"]["user_agent"], Value::Null);
}

/// Neither server escapes the spaces in a user name.
#[test]
fn user_names_with_spaces_and_brackets() {
    let name = |client: &str| from_client(client)["actor"]["user"]["name"].clone();
    assert_eq!(name("203.0.113.9 - John Smith"), "John Smith");
    assert_eq!(name(&format!("203.0.113.9 - x {TIME}")), format!("x {TIME}"));
    assert_eq!(name("203.0.113.9 - a - b"), "a - b");
    // [AS] log_remote_user writes an empty name as "".
    assert_eq!(name(r#"203.0.113.9 - """#), "");
    assert_eq!(name(r#"203.0.113.9 a] """#), "");
}

/// A quote in a name is always escaped, so it cannot start a second request.
#[test]
fn a_user_name_cannot_forge_the_request() {
    for quote in [r#"\""#, r"\x22"] {
        let forged = format!("x {TIME} {quote}GET /forged HTTP/1.1{quote} 200 1");
        let e = from_client(&format!("203.0.113.9 - {forged}"));
        assert_eq!(e["http_request"]["url"]["path"], "/");
        assert_eq!(e["actor"]["user"]["name"], format!("x {TIME} \"GET /forged HTTP/1.1\" 200 1"));
    }
}

/// [A] on %u: "If the status code for the request is 401, then this value should not be trusted".
#[test]
fn a_refused_user_name_is_marked() {
    let line = |status| parsed(&format!(r#"203.0.113.9 - admin {TIME} "GET / HTTP/1.1" {status} 5"#));
    assert_eq!(line(401)["unmapped"]["parse_warnings"], json!(["unverified_user"]));
    assert_eq!(line(200)["unmapped"], json!({}));
}

/// The virtual host formats put a server name in front. Which part is the client
/// cannot be told for sure, so no address is reported.
#[test]
fn an_unclear_client_is_not_guessed() {
    for client in [
        "www.example.com 203.0.113.9 - -",
        "www.example.com client.example.net - -",
        "www.example.com:80 203.0.113.9 - -",
    ] {
        let e = from_client(client);
        assert_eq!((&e["src_endpoint"], &e["actor"]), (&Value::Null, &Value::Null), "{client}");
        assert_eq!(e["unmapped"], json!({"client_fields": client, "parse_warnings": ["ambiguous_fields"]}));
        assert_eq!(detected(&format!(r#"{client} {TIME} "GET / HTTP/1.1" 200 5"#)), None, "{client}");
    }
}

/// [AS] ap_escape_logitem: \" \\ \n \r \t \b \v, and \xhh for the rest.
#[test]
fn apache_escapes_are_undone() {
    assert_eq!(with_agent(r#"a\"b\\c\td\x1be"#)["http_request"]["user_agent"], "a\"b\\c\td\u{1b}e");
    assert_eq!(with_agent(r"\n\r\b\v")["http_request"]["user_agent"], "\n\r\u{8}\u{b}");
    // An escaped backslash does not escape what follows it.
    assert_eq!(with_agent(r"\\x41\\")["http_request"]["user_agent"], r"\x41\");
}

/// [N] "characters " \ and other characters with values less than 32 or above 126 are escaped as \xXX".
#[test]
fn nginx_escapes_are_undone() {
    assert_eq!(with_agent(r"a\x22b\x5Cx41")["http_request"]["user_agent"], r#"a"b\x41"#);
    let e = with_agent(r"caf\xC3\xA9");
    assert_eq!(e["http_request"]["user_agent"], "café");
    assert_eq!(e["unmapped"], json!({}));
}

#[test]
fn escapes_that_cannot_be_undone_are_kept_and_marked() {
    for agent in [r"caf\xE9", r"\xZZ", r"\q", r"\x4", r"\u0041"] {
        let e = with_agent(agent);
        assert_eq!(e["http_request"]["user_agent"], agent);
        assert_eq!(e["unmapped"]["parse_warnings"], json!(["undecoded_escape"]), "{agent}");
    }
}

#[test]
fn decoded_control_characters_are_marked() {
    let e = with_request(r"GET /a\x0D\x0ASet-Cookie:x HTTP/1.1");
    assert_eq!(e["http_request"]["url"]["path"], "/a\r\nSet-Cookie:x");
    assert_eq!(e["message"], r"GET /a\x0D\x0ASet-Cookie:x HTTP/1.1");
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["control_characters"]));
}

/// RFC 9112 section 3.2: the four forms of a request target.
#[test]
fn request_target_forms() {
    let url = |request: &str| with_request(request)["http_request"]["url"].clone();
    assert_eq!(url("GET /where?q=now HTTP/1.1"), json!({"path": "/where", "query_string": "q=now"}));
    assert_eq!(url("GET /a?b=/c?d HTTP/1.1"), json!({"path": "/a", "query_string": "b=/c?d"}));
    assert_eq!(url("GET /? HTTP/1.1"), json!({"path": "/", "query_string": ""}));
    assert_eq!(
        url("GET http://www.example.org:8080/pub/WWW/?x HTTP/1.1"),
        json!({
            "url_string": "http://www.example.org:8080/pub/WWW/?x",
            "scheme": "http",
            "hostname": "www.example.org",
            "port": 8080,
            "path": "/pub/WWW/",
            "query_string": "x",
        })
    );
    assert_eq!(
        url("CONNECT www.example.com:80 HTTP/1.1"),
        json!({"url_string": "www.example.com:80", "hostname": "www.example.com", "port": 80})
    );
    assert_eq!(url("OPTIONS * HTTP/1.1"), json!({"path": "*"}));
}

#[test]
fn the_host_of_a_url_is_the_real_one() {
    let host = |target: &str| {
        let url = with_request(&format!("GET {target} HTTP/1.1"))["http_request"]["url"].clone();
        assert_eq!(url["url_string"], target);
        url["hostname"].clone()
    };
    // RFC 3986 section 3.2: user information ends at "@".
    assert_eq!(host("http://good.example@evil.example/"), "evil.example");
    assert_eq!(host("http://[2001:db8::1]:80/"), "2001:db8::1");
    assert_eq!(host("http://evil.example?@good.example/"), "evil.example");
    assert_eq!(host("http://bad host/"), Value::Null);
    assert_eq!(host("http://a.example:99999/"), Value::Null);
}

/// OCSF numbers the methods; the rest are 99 with the name in activity_name.
#[test]
fn methods() {
    for (method, id) in
        [("CONNECT", 1), ("DELETE", 2), ("GET", 3), ("HEAD", 4), ("OPTIONS", 5), ("POST", 6), ("PUT", 7)]
    {
        let e = with_request(&format!("{method} / HTTP/1.1"));
        assert_eq!((&e["activity_id"], &e["http_request"]["http_method"]), (&json!(id), &json!(method)));
        assert_eq!(e["activity_name"], Value::Null);
    }
    // RFC 9110 section 9.1: the method is case-sensitive.
    for method in ["get", "FOO", "X-Y!"] {
        let e = with_request(&format!("{method} / HTTP/1.1"));
        assert_eq!((&e["type_uid"], &e["activity_name"]), (&json!(400_299), &json!(method)));
        assert_eq!(e["http_request"], json!({"url": {"path": "/"}, "version": "1.1"}));
    }
}

#[test]
fn request_lines_that_break_the_rules() {
    // RFC 1945 section 4.1: a simple request has no version.
    let e = with_request("GET /old");
    assert_eq!(e["http_request"], json!({"http_method": "GET", "url": {"path": "/old"}}));
    // The target keeps its spaces.
    assert_eq!(with_request("GET /a b HTTP/1.1")["http_request"]["url"]["path"], "/a b");
    // TLS or another protocol on a plain port, and requests that never arrived.
    for request in [r"\x16\x03\x01\x02", "", "-", r"\n", "SSH-2.0-Go", "HELP", "hello there", "GET  HTTP/1.1"] {
        let e = with_request(request);
        assert_eq!((&e["activity_id"], &e["http_request"]), (&json!(0), &Value::Null), "{request}");
        assert_eq!(e["message"], request);
        assert_eq!(e["http_response"]["code"], 200);
    }
}

#[test]
fn a_bad_request_keeps_its_user_agent() {
    let e = parsed(&format!(r#"203.0.113.9 - - {TIME} "-" 400 0 "http://a.example/" "scanner""#));
    assert_eq!(e["http_request"], json!({"referrer": "http://a.example/", "user_agent": "scanner"}));
}

#[test]
fn status_and_size() {
    let short = |e: Value| (e["status_id"].clone(), e["status_code"].clone(), e["http_response"].clone());
    assert_eq!(short(with_result("304 0")), (json!(1), json!("304"), json!({"code": 304, "body_length": 0})));
    assert_eq!(short(with_result("404 5")), (json!(2), json!("404"), json!({"code": 404, "body_length": 5})));
    assert_eq!(short(with_result("503 5")).0, 2);
    // [A] %b: "a '-' rather than a 0 when no bytes are sent".
    assert_eq!(short(with_result("204 -")).2, json!({"code": 204, "body_length": 0}));
    // [NS] ngx_http_log_status: 000 when there was no status, 009 for HTTP/0.9.
    assert_eq!(short(with_result("000 0")), (Value::Null, json!("000"), json!({"code": 0, "body_length": 0})));
    assert_eq!(short(with_result("009 0")).0, Value::Null);
    assert_eq!(with_result("200 5000000000")["http_response"]["body_length"], 5_000_000_000_i64);
}

/// nginx's sample configuration adds "$http_x_forwarded_for" at the end. What an
/// extra field means depends on the configuration, so it is kept but not named.
#[test]
fn extra_fields_are_kept() {
    let line = format!(r#"203.0.113.9 - - {TIME} "GET / HTTP/1.1" 200 5"#);
    let e = parsed(&format!(r#"{line} "-" "curl/8.0" "198.51.100.7" 0.005"#));
    assert_eq!(e["http_request"]["user_agent"], "curl/8.0");
    assert_eq!(e["unmapped"], json!({"extra_fields": r#""198.51.100.7" 0.005"#}));
    // Cut off, or a format of its own.
    for rest in [r#""-" "Mozil"#, "0.005", r#""only one""#, r#""-""-""#] {
        let e = parsed(&format!("{line} {rest}"));
        assert_eq!(e["unmapped"], json!({"extra_fields": rest}));
        assert_eq!(e["metadata"]["log_format"], "common");
    }
}

#[test]
fn unreadable_lines_say_why() {
    let line = |time: &str| format!(r#"203.0.113.9 - - {time} "GET / HTTP/1.1" 200 5 "-" "-""#);
    for time in ["[31/Feb/2026:10:00:00 +0000]", "[10/Okt/2026:10:00:00 +0000]", "[10/Oct/2026:25:00:00 +0000]"] {
        assert_eq!(reason(&line(time)), Reason::BadTimestamp, "{time}");
    }
    for time in ["[2026-12-25T10:00:00+00:00]", "10/Oct/2026:10:00:00 +0000", "[]"] {
        assert_eq!(reason(&line(time)), Reason::MissingFields, "{time}");
    }
    let start = format!("203.0.113.9 - - {TIME}");
    for rest in [
        "",
        r#" "GET /"#,
        r#" "GET / HTTP/1.1""#,
        r#" "GET /" 20 5"#,
        r#" "GET /" 2000 5"#,
        r#" "GET /" - 5"#,
        r#" "GET /" 200"#,
        r#" "GET /" 200 x"#,
        r#" "GET /" 200 5x"#,
        r#" "GET /" 200 99999999999999999999"#,
        r#" "a"b" 200 5"#,
    ] {
        assert_eq!(reason(&format!("{start}{rest}")), Reason::MissingFields, "{rest}");
    }
    assert_eq!(reason(&format!(r#"- {TIME} "GET / HTTP/1.1" 200 5"#)), Reason::MissingFields);
    assert_eq!(reason("Dec 25 10:00:00 web1 sshd[1]: x"), Reason::MissingFields);
}

/// Web servers can also log through syslog. The syslog header decides the format.
#[test]
fn syslog_lines_stay_syslog() {
    let line = format!(r#"<190>Dec 25 10:00:00 web1 nginx: 203.0.113.9 - - {TIME} "GET / HTTP/1.1" 200 5 "-" "-""#);
    assert_eq!(detected(&line), Some(Format::Syslog3164));
}

#[test]
fn invalid_utf8_is_kept() {
    let line =
        [r#"203.0.113.9 - - [10/Oct/2000:13:55:36 -0700] "GET /"#.as_bytes(), b"\xff", br#" HTTP/1.1" 200 5"#].concat();
    let e = event_with(&line, &combined());
    assert_eq!(e["http_request"]["url"]["path"], "/\u{fffd}");
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["invalid_utf8"]));
}
