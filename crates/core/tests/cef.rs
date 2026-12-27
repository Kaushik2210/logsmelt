//! Common Event Format.
//!
//! [C] "Implementing ArcSight Common Event Format (CEF) - Version 27", January 2024
//! https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn cef() -> Options {
    Options { format: Some(Format::Cef), ..options() }
}

fn parsed(line: &str) -> Value {
    event_with(line.as_bytes(), &cef())
}

fn reason(line: &str) -> Reason {
    reason_with(line.as_bytes(), &cef())
}

fn detected(line: &str) -> Option<Format> {
    detect(&Line::new(line.as_bytes()))
}

/// An event with only this extension.
fn with(extension: &str) -> Value {
    parsed(&format!("CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|{extension}"))
}

fn extension(text: &str) -> Value {
    with(text)["unmapped"]["extension"].clone()
}

fn warnings(e: &Value) -> Value {
    e["unmapped"]["parse_warnings"].clone()
}

/// [C] page 7, "For CEF 0.x version".
#[test]
fn the_example_in_the_standard() {
    let line = "Sep 19 08:26:10 host CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|src=10.0.0.1 dst=2.1.2.2 spt=1232";
    assert_eq!(
        parsed(line),
        json!({
            "class_uid": 4001,
            "category_uid": 4,
            "activity_id": 0,
            "type_uid": 400_100,
            "severity_id": 5,
            "time": 1_789_806_370_000_i64,
            "message": "worm successfully stopped",
            "metadata": {
                "version": "1.10.0",
                "profiles": ["host"],
                "product": {"name": "threatmanager", "vendor_name": "Security", "version": "1.0"},
                "event_code": "100",
                "log_format": "cef",
                "log_version": "0",
                "original_time": "Sep 19 08:26:10",
            },
            "device": {"hostname": "host", "type_id": 0},
            "src_endpoint": {"ip": "10.0.0.1", "port": 1232},
            "dst_endpoint": {"ip": "2.1.2.2"},
            "connection_info": {"direction_id": 0},
            "raw_data": line,
            "unmapped": {"severity": "10", "time_inferred": ["year", "timezone"]},
        })
    );
    // "For CEF 1.x version"
    assert_eq!(parsed(&line.replace("CEF:0", "CEF:1"))["metadata"]["log_version"], "1");
}

/// [C] page 8: the examples for escaping `|`, `\` and `=`.
#[test]
fn escapes_in_the_header_and_the_extension() {
    let prefix = "Sep 19 08:26:10 host CEF:0|security|threatmanager|1.0|100|";
    for (rest, name, act) in [
        (
            r"detected a \| in message|10|src=10.0.0.1 act=blocked a | dst=1.1.1.1",
            "detected a | in message",
            "blocked a |",
        ),
        (
            r"detected a \\ in packet|10|src=10.0.0.1 act=blocked a \\ dst=1.1.1.1",
            r"detected a \ in packet",
            r"blocked a \",
        ),
        (
            r"detected a = in message|10|src=10.0.0.1 act=blocked a \= dst=1.1.1.1",
            "detected a = in message",
            "blocked a =",
        ),
    ] {
        let e = parsed(&format!("{prefix}{rest}"));
        assert_eq!(e["message"], name);
        assert_eq!(e["unmapped"]["extension"], json!({"act": act, "src": "10.0.0.1", "dst": "1.1.1.1"}));
        assert_eq!(warnings(&e), Value::Null);
    }
}

/// [C] pages 8 and 9: `\n` and `\r` stand for line breaks, in the extension only.
#[test]
fn line_breaks_in_values() {
    assert_eq!(extension(r"msg=Detected a threat.\n No action needed")["msg"], "Detected a threat.\n No action needed");
    assert_eq!(extension(r"msg=a\rb")["msg"], "a\rb");
    assert_eq!(warnings(&with(r"msg=a\nb")), Value::Null);
    let e = parsed(r"CEF:0|a|b|1|2|x\ny|3|");
    assert_eq!((&e["message"], warnings(&e)), (&json!(r"x\ny"), json!(["undecoded_escape"])));
}

/// [C] page 6, the note on the message ID: `=`, `%` and `#` may be escaped there.
#[test]
fn message_ids_may_escape_more() {
    assert_eq!(parsed(r"CEF:0|a|b|1|x\=\%\#|n|3|")["metadata"]["event_code"], "x=%#");
}

#[test]
fn a_backslash_that_escapes_nothing_is_kept_and_flagged() {
    let e = with(r"filePath=C:\Program Files\x.exe fname=x.exe");
    assert_eq!(e["unmapped"]["extension"], json!({"filePath": r"C:\Program Files\x.exe", "fname": "x.exe"}));
    assert_eq!(warnings(&e), json!(["undecoded_escape"]));
    assert_eq!(extension("msg=end\\")["msg"], "end\\");
}

/// [C] page 7: "If a field contains a space, such as a file name, this is valid",
/// and page 8 on spaces before a key and at the end.
#[test]
fn spaces_in_and_after_values() {
    assert_eq!(
        extension("filePath=/user/username/dir/my file name.txt a=b")["filePath"],
        "/user/username/dir/my file name.txt"
    );
    assert_eq!(extension("msg=two   a=b  "), json!({"msg": "two  ", "a": "b"}));
    // Many products write a space after the last pipe.
    assert_eq!(extension(" a=b"), json!({"a": "b"}));
    assert_eq!(extension("a= b="), json!({"a": "", "b": ""}));
}

/// [C] page 6, severity.
#[test]
fn severities() {
    for (written, id) in [
        ("0", 0),
        ("1", 2),
        ("3", 2),
        ("4", 3),
        ("6", 3),
        ("7", 4),
        ("8", 4),
        ("9", 5),
        ("10", 5),
        ("Unknown", 0),
        ("Low", 2),
        ("Medium", 3),
        ("High", 4),
        ("Very-High", 5),
        ("very-high", 5),
        ("11", 0),
        ("", 0),
        ("urgent", 0),
        ("-1", 0),
    ] {
        let e = parsed(&format!("<134>CEF:0|a|b|1|2|n|{written}|"));
        assert_eq!((&e["severity_id"], &e["unmapped"]["severity"]), (&json!(id), &json!(written)));
    }
}

/// [C] page 7: "All of the following fields must be present."
#[test]
fn lines_that_are_not_complete_cef() {
    assert_eq!(reason("CEF:0|a|b|1|2|n"), Reason::MissingFields);
    assert_eq!(reason("CEF:0|a|b|1|2|n|10"), Reason::MissingFields);
    assert_eq!(reason(r"CEF:0|a|b|1|2|n|10\|src=1.1.1.1"), Reason::MissingFields);
    assert_eq!(reason("CEF:2|a|b|1|2|n|3|"), Reason::UnsupportedVersion);
    assert_eq!(reason("CEF:x|a|b|1|2|n|3|"), Reason::MissingHeader);
    assert_eq!(reason("cef:0|a|b|1|2|n|3|"), Reason::MissingHeader);
    assert_eq!(reason("Dec 25 10:00:00 host app: hello"), Reason::MissingHeader);
    let few = Options { max_fields: 2, ..cef() };
    assert_eq!(reason_with(b"CEF:0|a|b|1|2|n|3|a=1 b=2 c=3", &few), Reason::TooManyFields);
    assert_eq!(event_with(b"CEF:0|a|b|1|2|n|3|a=1 b=2", &few)["class_uid"], 0);
}

/// Empty header fields are common, though the standard wants them filled.
#[test]
fn empty_header_fields() {
    let e = parsed("CEF:0||||||||");
    assert_eq!(e["metadata"]["product"], json!({"name": "unknown"}));
    assert_eq!((&e["message"], &e["metadata"]["event_code"]), (&json!(""), &Value::Null));
    assert_eq!(e["unmapped"]["extra_fields"], "|");
}

/// [C] page 4: syslog carries CEF. Every kind of syslog header works.
#[test]
fn syslog_headers() {
    let event = "CEF:0|a|b|1|2|Alert: x|3|k=v";
    for (header, host, program) in [
        ("", None, None),
        ("<134>", None, None),
        ("Dec 25 10:00:00 fw1 ", Some("fw1"), None),
        ("<134>Dec 25 10:00:00 fw1 ", Some("fw1"), None),
        ("<134>Dec 25 10:00:00 ", None, None),
        ("Dec 25 10:00:00 fw1 agent[7]: ", Some("fw1"), Some("agent")),
        ("2026-12-25T10:00:00Z fw1 ", Some("fw1"), None),
        ("<134>1 2026-12-25T10:00:00Z fw1 agent - - - ", Some("fw1"), Some("agent")),
        ("<134>1 2026-12-25T10:00:00Z fw1 agent - - - \u{feff}", Some("fw1"), Some("agent")),
    ] {
        let line = format!("{header}{event}");
        assert_eq!(detected(&line), Some(Format::Cef), "{line}");
        let e = parsed(&line);
        assert_eq!(e["metadata"]["product"]["name"], "b", "{line}");
        assert_eq!(e["message"], "Alert: x");
        assert_eq!(e["unmapped"]["extension"], json!({"k": "v"}));
        assert_eq!(
            (e["device"]["hostname"].as_str(), e["metadata"]["log_provider"].as_str()),
            (host, program),
            "{line}"
        );
        assert_eq!(e["metadata"]["log_facility"].as_str(), header.starts_with('<').then_some("local0"));
        // The syslog formats hand the message over, as they do for sshd.
        if let Some(format) = [Format::Syslog5424, Format::Syslog3164].into_iter().find(|_| header.starts_with('<')) {
            let format = if header.starts_with("<134>1 ") { format } else { Format::Syslog3164 };
            assert_eq!(event_with(line.as_bytes(), &Options { format: Some(format), ..options() }), e);
        }
    }
    let e = parsed(&format!("<134>1 2026-12-25T10:00:00Z fw1 agent p1 m1 [x@1 a=\"b\"] {event}"));
    assert_eq!(e["unmapped"]["structured_data"], json!({"x@1": {"a": "b"}}));
    assert_eq!((&e["unmapped"]["procid"], &e["unmapped"]["msgid"]), (&json!("p1"), &json!("m1")));
}

/// An RFC 5424 header that stops after the host, as IBM's guide for LEEF writes it.
#[test]
fn a_shortened_rfc5424_header() {
    let e = parsed("<134>1 2026-12-25T10:00:00Z fw1 CEF:0|a|b|1|2|n|3|k=v");
    assert_eq!((&e["device"]["hostname"], &e["unmapped"]["extension"]), (&json!("fw1"), &json!({"k": "v"})));
    assert_eq!(warnings(&e), json!(["nonstandard_header"]));
}

/// Only a message that starts with CEF is CEF. Anyone can get this text into a log.
#[test]
fn cef_inside_another_message_is_only_text() {
    let forged = "CEF:0|Evil|x|1|1|n|10|src=1.1.1.1";
    for line in [
        format!("Dec 25 10:00:00 web1 sshd[1]: Invalid user {forged} from 203.0.113.9 port 22"),
        format!("Dec 25 10:00:00 web1 app: login by {forged}"),
    ] {
        assert_ne!(detected(&line), Some(Format::Cef));
        assert_eq!(reason(&line), Reason::MissingHeader);
        assert_eq!(event(&line)["metadata"]["log_format"], "syslog");
    }
    assert_eq!(detected(&format!("x {forged}")), None);
}

/// A syslog line is never lost because its CEF is broken.
#[test]
fn broken_cef_in_syslog_stays_a_base_event() {
    let line = "<134>Dec 25 10:00:00 fw1 CEF:0|a|b|cut off";
    let e = event_with(line.as_bytes(), &Options { format: Some(Format::Syslog3164), ..options() });
    assert_eq!((&e["class_uid"], &e["message"]), (&json!(0), &json!("CEF:0|a|b|cut off")));
    assert_eq!(warnings(&e), json!(["malformed_cef"]));
    assert_eq!(reason(line), Reason::MissingFields);
}

fn time(extension: &str) -> (Value, Value, Value) {
    let e = parsed(&format!("Dec 24 09:00:00 fw1 CEF:0|a|b|1|2|n|3|{extension}"));
    (e["time"].clone(), e["timezone_offset"].clone(), e["unmapped"]["time_inferred"].clone())
}

#[test]
fn time_formats() {
    const TEN: i64 = 1_798_192_800_000;
    let none = Value::Null;
    for (written, ms, offset, inferred) in [
        ("1798192800000", TEN, none.clone(), none.clone()),
        ("Dec 25 10:00:00.250 UTC", TEN + 250, json!(0), json!(["year"])),
        ("Dec 25 10:00:00.250", TEN + 250, none.clone(), json!(["year", "timezone"])),
        ("Dec 25 10:00:00 GMT", TEN, json!(0), json!(["year"])),
        ("Dec 25 10:00:00", TEN, none.clone(), json!(["year", "timezone"])),
        ("Dec 25 2026 10:00:00.250 UTC", TEN + 250, json!(0), none.clone()),
        ("Dec 25 2026 10:00:00.250", TEN + 250, none.clone(), json!(["timezone"])),
        ("Dec 25 2026 10:00:00 UTC", TEN, json!(0), none.clone()),
        ("Dec 25 2026 10:00:00", TEN, none.clone(), json!(["timezone"])),
        // Java's zzz also reads offsets.
        ("Dec 25 2026 15:30:00 GMT+05:30", TEN, json!(330), none.clone()),
        ("Dec 25 2026 15:30:00 +0530", TEN, json!(330), none.clone()),
        // The names in RFC 2822 section 4.3 have one meaning. Others do not.
        ("Dec 25 2026 02:00:00 PST", TEN, json!(-480), none.clone()),
        ("Dec 25 2026 10:00:00 IST", TEN, none.clone(), json!(["timezone"])),
    ] {
        assert_eq!(time(&format!("rt={written}")), (json!(ms), offset, inferred), "{written}");
        let e = with(&format!("rt={written}"));
        assert_eq!(e["metadata"]["original_time"], written);
        assert_eq!(e["unmapped"]["extension"], Value::Null);
    }
    assert_eq!(time("rt=Jan  5 2026 10:00:00 UTC").0, json!(1_767_607_200_000_i64));
}

#[test]
fn a_given_zone_and_year_fill_the_gaps() {
    let zone = logsmelt_core::Zone::parse("+05:30").unwrap();
    let options = Options { year: Some(2020), zone, ..cef() };
    let at = |rt: &str| event_with(format!("CEF:0|a|b|1|2|n|3|rt={rt}").as_bytes(), &options);
    assert_eq!(at("Dec 25 2026 15:30:00")["time"], 1_798_192_800_000_i64);
    assert_eq!(at("Dec 25 15:30:00")["time"], 1_608_890_400_000_i64);
    assert_eq!(at("Dec 25 10:00:00 UTC")["time"], 1_608_890_400_000_i64);
    assert_eq!(at("Dec 25 10:00:00 UTC")["unmapped"].get("time_inferred"), None);
}

/// rt, else end, else start, else the syslog header.
#[test]
fn which_time_is_used() {
    let syslog = time("a=b");
    assert_eq!(syslog.2, json!(["year", "timezone"]));
    assert_eq!(time("start=1798192800001 end=1798192800002 rt=1798192800003").0, 1_798_192_800_003_i64);
    let e = with("start=1798192800001 end=1798192800002");
    assert_eq!(e["time"], 1_798_192_800_002_i64);
    assert_eq!(e["unmapped"]["extension"], json!({"start": "1798192800001", "end": "1798192800002"}));
    assert_eq!(time("start=1798192800001").0, 1_798_192_800_001_i64);
    // Without any time, the reference is used and marked.
    assert_eq!(with("a=b")["unmapped"]["time_inferred"], json!(["time"]));
}

/// Seconds would be a date in 1970, so they are not taken for milliseconds.
#[test]
fn an_unreadable_time_is_kept_and_flagged() {
    for bad in [
        "1798192800",
        "1798192800000000",
        "3/30/2022 10:55:34 AM",
        "Feb 30 2026 10:00:00",
        "Dec 25 2026 10:00:00 a/b",
        "x",
    ] {
        let e = parsed(&format!("Dec 24 09:00:00 fw1 CEF:0|a|b|1|2|n|3|rt={bad}"));
        assert_eq!(e["metadata"]["original_time"], "Dec 24 09:00:00", "{bad}");
        assert_eq!(e["unmapped"]["extension"]["rt"], bad);
        assert_eq!(warnings(&e), json!(["unreadable_time"]));
    }
}

/// Network Activity needs two ends and a port or an IP protocol. Everything else
/// is a Base Event, because CEF does not say what kind of event it carries.
#[test]
fn which_events_are_network_activity() {
    let class = |text: &str| with(text)["class_uid"].clone();
    assert_eq!(class("src=10.0.0.1 dst=10.0.0.2 dpt=443"), 4001);
    assert_eq!(class("shost=a dhost=b proto=TCP"), 4001);
    assert_eq!(class("src=10.0.0.1 dhost=b proto=1"), 4001);
    for base in [
        "",
        "src=10.0.0.1 dst=10.0.0.2",
        "src=10.0.0.1 spt=1 proto=TCP",
        "src=10.0.0.1 dst=not-an-address dpt=1",
        "src=10.0.0.1 dst=10.0.0.2 proto=HTTPS",
        "src=10.0.0.1 dst=10.0.0.2 dpt=65536",
        "suser=a duser=b shost=c dhost=d",
    ] {
        let e = with(base);
        assert_eq!((&e["class_uid"], &e["type_uid"]), (&json!(0), &json!(0)), "{base}");
        assert_eq!((e.get("src_endpoint"), e.get("dst_endpoint"), e.get("connection_info")), (None, None, None));
    }
    assert_eq!(extension("src=10.0.0.1 dst=10.0.0.2 app=x"), json!({"src": "10.0.0.1", "dst": "10.0.0.2", "app": "x"}));
}

#[test]
fn a_firewall_event() {
    let e = with(
        "act=Drop app=HTTPS proto=TCP src=2001:db8::1 shost=pc1.example spt=50000 dst=192.0.2.1 dhost=www.example dpt=443 \
         deviceDirection=1 in=10 out=20 cnt=3 externalId=77 reason=policy 4 dvc=192.0.2.254 dvchost=fw1 cs1Label=Rule Name cs1=deny all",
    );
    assert_eq!(e["class_uid"], 4001);
    assert_eq!(e["src_endpoint"], json!({"ip": "2001:db8::1", "hostname": "pc1.example", "port": 50000}));
    assert_eq!(e["dst_endpoint"], json!({"ip": "192.0.2.1", "hostname": "www.example", "port": 443}));
    assert_eq!(e["connection_info"], json!({"protocol_num": 6, "protocol_name": "tcp", "direction_id": 2}));
    assert_eq!(e["app_protocol_name"], "HTTPS");
    assert_eq!((&e["action_id"], &e["action"]), (&json!(2), &json!("Denied")));
    assert_eq!((&e["count"], &e["status_detail"]), (&json!(3), &json!("policy 4")));
    assert_eq!(e["metadata"]["original_event_uid"], "77");
    assert_eq!(e["metadata"]["profiles"], json!(["host", "security_control"]));
    assert_eq!(e["device"], json!({"hostname": "fw1", "ip": "192.0.2.254", "type_id": 0}));
    // Drop and reject are both Denied, so the word stays. Vendors disagree on which way "in" is.
    assert_eq!(
        e["unmapped"]["extension"],
        json!({"act": "Drop", "in": "10", "out": "20", "cs1Label": "Rule Name", "cs1": "deny all"})
    );
}

#[test]
fn protocols() {
    let info = |proto: &str| with(&format!("src=10.0.0.1 dst=10.0.0.2 dpt=1 proto={proto}"))["connection_info"].clone();
    assert_eq!(info("17"), json!({"protocol_num": 17, "protocol_name": "udp", "direction_id": 0}));
    assert_eq!(info("ICMP"), json!({"protocol_num": 1, "protocol_name": "icmp", "direction_id": 0}));
    assert_eq!(info("200"), json!({"protocol_num": 200, "direction_id": 0}));
    assert_eq!(info("256"), json!({"direction_id": 0}));
    assert_eq!(
        extension("src=10.0.0.1 dst=10.0.0.2 dpt=1 proto=256 deviceDirection=2"),
        json!({"proto": "256", "deviceDirection": "2"})
    );
}

#[test]
fn actions_and_outcomes() {
    for (act, id, name) in
        [("allow", 1, "Allowed"), ("Accept", 1, "Allowed"), ("BLOCKED", 2, "Denied"), ("reset", 99, "reset")]
    {
        let e = with(&format!("act={act}"));
        assert_eq!((&e["action_id"], &e["action"]), (&json!(id), &json!(name)));
        assert_eq!(e["metadata"]["profiles"], json!(["security_control"]));
        assert_eq!(e["unmapped"]["extension"]["act"], act);
    }
    for (outcome, id, name) in [("success", 1, "Success"), ("Failure", 2, "Failure"), ("partial", 99, "partial")] {
        let e = with(&format!("outcome={outcome}"));
        assert_eq!((&e["status_id"], &e["status"]), (&json!(id), &json!(name)));
        assert_eq!(e["unmapped"].get("extension"), None);
    }
    assert_eq!((with("act=").get("action_id"), with("outcome=").get("status_id")), (None, None));
}

#[test]
fn the_source_user_is_the_actor() {
    let e = with(r"suser=CORP\\alice suid=1001 duser=root");
    assert_eq!(e["actor"], json!({"user": {"name": r"CORP\alice", "uid": "1001"}}));
    assert_eq!(e["metadata"]["profiles"], json!(["host"]));
    assert_eq!(e["unmapped"]["extension"], json!({"duser": "root"}));
    assert_eq!(with("suser=").get("actor"), None);
}

/// The event's own device wins over the syslog host, which may be a relay.
#[test]
fn device_and_relay() {
    let e = parsed("Dec 25 10:00:00 relay1 CEF:0|a|b|1|2|n|3|dvc=192.0.2.254");
    assert_eq!(e["device"], json!({"ip": "192.0.2.254", "type_id": 0}));
    assert_eq!(e["unmapped"]["syslog_host"], "relay1");
    let same = parsed("Dec 25 10:00:00 fw1 CEF:0|a|b|1|2|n|3|dvc=192.0.2.254 dvchost=fw1");
    assert_eq!(same["unmapped"].get("syslog_host"), None);
    // An address where a name belongs.
    assert_eq!(extension("dvc=192.0.2.254 dvchost=192.0.2.254"), json!({"dvchost": "192.0.2.254"}));
}

/// A key that occurs twice may have been added by someone else, so neither copy
/// is used.
#[test]
fn repeated_keys_are_not_trusted() {
    let e = with("src=10.0.0.1 dst=10.0.0.2 dpt=1 msg=hello src=6.6.6.6");
    assert_eq!((&e["class_uid"], &warnings(&e)), (&json!(0), &json!(["ambiguous_fields"])));
    assert_eq!(
        e["unmapped"]["extension"],
        json!({"src": ["10.0.0.1", "6.6.6.6"], "dst": "10.0.0.2", "dpt": "1", "msg": "hello"})
    );
}

/// [C] page 8 wants `=` escaped. Where it cannot start a key, the meaning is clear.
#[test]
fn unescaped_equals_signs() {
    let e = with("request=https://foo.example/?id=foo&a=bar dst=2.2.2.2 msg=status=ok data=YWI==");
    assert_eq!(
        e["unmapped"]["extension"],
        json!({"request": "https://foo.example/?id=foo&a=bar", "dst": "2.2.2.2", "msg": "status=ok", "data": "YWI=="})
    );
    assert_eq!(warnings(&e), json!(["unescaped_equals"]));
    assert_eq!(warnings(&with(r"msg=a\=b c=d")), Value::Null);
}

#[test]
fn keys() {
    // Custom keys are alphanumeric ([C] page 40), but real ones also use these.
    assert_eq!(
        extension("a_b=1 c.d=2 e-f=3 g[0]=4 _h=5"),
        json!({"a_b": "1", "c.d": "2", "e-f": "3", "g[0]": "4", "_h": "5"})
    );
    // A custom key cannot replace a field of ours.
    let e = with("parse_warnings=x severity=y time_inferred=z");
    assert_eq!(e["unmapped"]["severity"], "10");
    assert_eq!(e["unmapped"]["extension"]["parse_warnings"], "x");
    // Text that belongs to no key.
    let e = with("free text src=1.1.1.1");
    assert_eq!(
        (&e["unmapped"]["extra_fields"], &e["unmapped"]["extension"]),
        (&json!("free text"), &json!({"src": "1.1.1.1"}))
    );
}
