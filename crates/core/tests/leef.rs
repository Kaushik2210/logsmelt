//! Log Event Extended Format, versions 1.0 and 2.0.
//!
//! IBM owns the format, but its site refuses automated access. These tests cite the
//! edition that Juniper publishes for JSA, its version of QRadar, read in December 2026:
//! https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa-leef/topics/concept/
//! [C] jsa-leef-leef-event-components.html
//! [A] jsa-leef-predefined-leef-event-attributes.html
//! [D] jsa-leef-custom-event-date-format.html
//! [K] concept-jsa-leef-custom-event-keys.html
//! [J] SimpleDateFormat, which [D] refers to for the letters in `devTimeFormat`
//! https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/text/SimpleDateFormat.html
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn leef() -> Options {
    Options { format: Some(Format::Leef), ..options() }
}

fn parsed(line: &str) -> Value {
    event_with(line.as_bytes(), &leef())
}

fn reason(line: &str) -> Reason {
    reason_with(line.as_bytes(), &leef())
}

fn detected(line: &str) -> Option<Format> {
    detect(&Line::new(line.as_bytes()))
}

/// A LEEF 1.0 event with only these attributes.
fn with(attributes: &str) -> Value {
    parsed(&format!("LEEF:1.0|Microsoft|MSExchange|2013 SP1|15345|{attributes}"))
}

fn attributes(text: &str) -> Value {
    with(text)["unmapped"]["attributes"].clone()
}

fn warnings(e: &Value) -> Value {
    e["unmapped"]["parse_warnings"].clone()
}

/// The header, syslog header and attributes that [C] gives as examples.
#[test]
fn the_examples_in_the_guide() {
    let line = "Jan 18 11:07:53 myhostname LEEF:1.0|Microsoft|MSExchange|2013 SP1|15345|\
                src=192.0.2.0\tdst=172.50.123.1\tsev=5\tcat=anomaly\tsrcPort=81\tdstPort=21\tusrName=joe.black";
    assert_eq!(
        parsed(line),
        json!({
            "class_uid": 4001,
            "category_uid": 4,
            "activity_id": 0,
            "type_uid": 400_100,
            "severity_id": 3,
            "time": 1_768_734_473_000_i64,
            "message": "15345",
            "metadata": {
                "version": "1.10.0",
                "profiles": ["host"],
                "product": {"name": "MSExchange", "vendor_name": "Microsoft", "version": "2013 SP1"},
                "event_code": "15345",
                "log_format": "leef",
                "log_version": "1.0",
                "original_time": "Jan 18 11:07:53",
            },
            "device": {"hostname": "myhostname", "type_id": 0},
            "actor": {"user": {"name": "joe.black"}},
            "src_endpoint": {"ip": "192.0.2.0", "port": 81},
            "dst_endpoint": {"ip": "172.50.123.1", "port": 21},
            "connection_info": {"direction_id": 0},
            "raw_data": line,
            "unmapped": {"attributes": {"sev": "5", "cat": "anomaly"}, "time_inferred": ["year", "timezone"]},
        })
    );
    let e = parsed("LEEF:2.0|Lancope|StealthWatch|6.5|41|^|src=192.0.2.0^dst=172.50.123.1^sev=5");
    assert_eq!((&e["metadata"]["log_version"], &e["metadata"]["event_code"]), (&json!("2.0"), &json!("41")));
    assert_eq!(e["unmapped"]["attributes"], json!({"src": "192.0.2.0", "dst": "172.50.123.1", "sev": "5"}));
}

/// [C] "An EventID can contain either a numeric identifier or a text description".
#[test]
fn the_event_id_is_the_code_and_the_message() {
    let e = parsed("LEEF:1.0|Microsoft|MSExchange|2013|Logon Failure|");
    assert_eq!((&e["metadata"]["event_code"], &e["message"]), (&json!("Logon Failure"), &json!("Logon Failure")));
    assert_eq!(e["unmapped"].get("attributes"), None);
    let e = parsed("LEEF:1.0|||||");
    assert_eq!((&e["metadata"]["product"], e["metadata"].get("event_code")), (&json!({"name": "unknown"}), None));
}

/// [C] table 1 and the text above it: one character, or `0x` or `x` and 1 to 4 hex digits.
#[test]
fn delimiters_in_version_2() {
    for (written, separator) in [
        ("^", "^"),
        ("x5E", "^"),
        ("x5e", "^"),
        ("0x5E", "^"),
        ("0x005E", "^"),
        ("xa6", "\u{a6}"),
        ("\u{a6}", "\u{a6}"),
        ("x09", "\t"),
        ("x9", "\t"),
        ("\t", "\t"),
        ("x20AC", "\u{20ac}"),
        ("x", "x"),
        ("#", "#"),
        // [A], the last note: "If you use | as the delimiter".
        ("|", "|"),
        ("x7C", "|"),
        // Nothing between the pipes, so it stays a tab.
        ("", "\t"),
    ] {
        let line = format!("LEEF:2.0|v|p|1|id|{written}|a=1{separator}b= 2 {separator}{separator}c=3{separator}");
        let e = parsed(&line);
        assert_eq!(e["unmapped"]["attributes"], json!({"a": "1", "b": " 2 ", "c": "3"}), "{written:?}");
        assert_eq!(warnings(&e), Value::Null);
    }
}

/// [C] calls the character an alternative to the tab, so it can be left out.
#[test]
fn version_2_without_a_delimiter() {
    for attributes in ["a=1\tb=2|3", "a=1|x\tb=2|3"] {
        let e = parsed(&format!("LEEF:2.0|v|p|1|id|{attributes}"));
        assert_eq!(e["unmapped"]["attributes"]["b"], "2|3", "{attributes}");
    }
    // Not a delimiter: no digits, five digits, or not a character.
    for written in ["0x", "x12345", "xD800", "xG"] {
        let e = parsed(&format!("LEEF:2.0|v|p|1|id|{written}|a=1\tb=2"));
        assert_eq!(e["unmapped"]["attributes"], json!({(format!("{written}|a")): "1", "b": "2"}), "{written}");
    }
    // Version 1.0 has no such field.
    assert_eq!(attributes("^|a=1\tb=2^c=3"), json!({"^|a": "1", "b": "2^c=3"}));
}

#[test]
fn lines_that_are_not_complete_leef() {
    assert_eq!(reason("LEEF:1.0|a|b|1"), Reason::MissingFields);
    assert_eq!(reason("LEEF:1.0|a|b|1|id"), Reason::MissingFields);
    assert_eq!(reason("LEEF:1.0"), Reason::MissingFields);
    assert_eq!(reason("LEEF:3.0|a|b|1|id|"), Reason::UnsupportedVersion);
    assert_eq!(reason("LEEF:1.0x|a|b|1|id|"), Reason::MissingHeader);
    assert_eq!(reason("leef:1.0|a|b|1|id|"), Reason::MissingHeader);
    assert_eq!(reason("Dec 25 10:00:00 host app: hello"), Reason::MissingHeader);
    assert_eq!(reason("CEF:0|a|b|1|2|n|3|"), Reason::MissingHeader);
    assert_eq!(reason("Dec 25 10:00:00 host CEF:0|a|b|1|2|n|3|"), Reason::MissingHeader);
    let few = Options { max_fields: 2, ..leef() };
    assert_eq!(reason_with(b"LEEF:1.0|a|b|1|id|a=1\tb=2\tc=3", &few), Reason::TooManyFields);
    assert_eq!(event_with(b"LEEF:1.0|a|b|1|id|a=1\tb=2\t", &few)["class_uid"], 0);
}

/// [C] "The syslog header must conform to the formats specified in RFC 3164 or RFC 5424",
/// and it is optional. The four headers in the middle are its examples.
#[test]
fn syslog_headers() {
    let event = "LEEF:1.0|Some Vendor|Mail: x|1|id|k=v";
    for (header, host, program) in [
        ("", None, None),
        ("<134>", None, None),
        ("<134>Dec 25 10:00:00 ", None, None),
        ("<13>Jan 18 11:07:53 192.168.1.1 ", Some("192.168.1.1"), None),
        ("Jan 18 11:07:53 myhostname ", Some("myhostname"), None),
        ("<13>1 2019-01-18T11:07:53.520Z 192.168.1.1 - - - - ", Some("192.168.1.1"), None),
        ("<133>1 2019-01-18T11:07:53.520+07:00 myhostname - - - - ", Some("myhostname"), None),
        ("Dec 25 10:00:00 fw1 agent[7]: ", Some("fw1"), Some("agent")),
        ("<134>1 2026-12-25T10:00:00Z fw1 agent - - - \u{feff}", Some("fw1"), Some("agent")),
    ] {
        let line = format!("{header}{event}");
        assert_eq!(detected(&line), Some(Format::Leef), "{line}");
        let e = parsed(&line);
        assert_eq!(e["metadata"]["product"], json!({"name": "Mail: x", "vendor_name": "Some Vendor", "version": "1"}));
        assert_eq!(e["unmapped"]["attributes"], json!({"k": "v"}));
        let device = &e["device"];
        assert_eq!(device["hostname"].as_str().or(device["ip"].as_str()), host, "{line}");
        assert_eq!(e["metadata"]["log_provider"].as_str(), program, "{line}");
        // Without a named format, and through the syslog format, the result is the same.
        assert_eq!(event_with(line.as_bytes(), &options()), e);
        if header.starts_with('<') {
            let format = if header.contains(">1 ") { Format::Syslog5424 } else { Format::Syslog3164 };
            assert_eq!(event_with(line.as_bytes(), &Options { format: Some(format), ..options() }), e);
        }
    }
}

/// [C]'s own examples of an RFC 5424 header stop after the host. RFC 5424 wants four
/// more fields there, so the event says that the header is not standard.
#[test]
fn the_guide_shortens_the_rfc5424_header() {
    let line = "<13>1 2019-01-18T11:07:53.520Z 192.168.1.1 LEEF:1.0|a|b|1|id|k=v";
    assert_eq!(detected(line), Some(Format::Leef));
    let e = parsed(line);
    assert_eq!((&e["device"]["ip"], &e["time"]), (&json!("192.168.1.1"), &json!(1_547_809_673_520_i64)));
    assert_eq!(warnings(&e), json!(["nonstandard_header"]));
}

/// Only a message that starts with LEEF is LEEF. Anyone can get this text into a log.
#[test]
fn leef_inside_another_message_is_only_text() {
    let forged = "LEEF:1.0|Evil|x|1|1|src=1.1.1.1";
    for line in [
        format!("Dec 25 10:00:00 web1 sshd[1]: Invalid user {forged} from 203.0.113.9 port 22"),
        format!("Dec 25 10:00:00 web1 app: login by {forged}"),
    ] {
        assert_ne!(detected(&line), Some(Format::Leef));
        assert_eq!(reason(&line), Reason::MissingHeader);
        assert_eq!(event(&line)["metadata"]["log_format"], "syslog");
    }
    assert_eq!(detected(&format!("x {forged}")), None);
    // The other wrapper inside a value.
    let e = with("msg=CEF:0|a|b|1|2|n|3|");
    assert_eq!(
        (&e["metadata"]["log_format"], &e["unmapped"]["attributes"]["msg"]),
        (&json!("leef"), &json!("CEF:0|a|b|1|2|n|3|"))
    );
}

/// A syslog line is never lost because its LEEF is broken.
#[test]
fn broken_leef_in_syslog_stays_a_base_event() {
    let line = "<134>Dec 25 10:00:00 fw1 LEEF:1.0|a|b|cut off";
    let e = event_with(line.as_bytes(), &Options { format: Some(Format::Syslog3164), ..options() });
    assert_eq!((&e["class_uid"], &e["message"]), (&json!(0), &json!("LEEF:1.0|a|b|cut off")));
    assert_eq!(warnings(&e), json!(["malformed_leef"]));
    assert_eq!(reason(line), Reason::MissingFields);
}

/// [A] `sev`: 1 is the lowest and 10 the highest. Where Low ends is not said there,
/// so the bands are the ones CEF defines.
#[test]
fn severities() {
    for (written, id) in [
        ("1", 2),
        ("3", 2),
        ("4", 3),
        ("6", 3),
        ("7", 4),
        ("8", 4),
        ("9", 5),
        ("10", 5),
        ("0", 0),
        ("11", 0),
        ("High", 0),
        ("", 0),
    ] {
        let e = with(&format!("sev={written}"));
        assert_eq!((&e["severity_id"], &e["unmapped"]["attributes"]["sev"]), (&json!(id), &json!(written)));
    }
    let e = with("a=b");
    assert_eq!((&e["severity_id"], e["unmapped"].get("severity")), (&json!(0), None));
}

fn time(attributes: &str) -> (Value, Value, Value) {
    let e = parsed(&format!("Dec 24 09:00:00 fw1 LEEF:1.0|a|b|1|id|{attributes}"));
    (e["time"].clone(), e["timezone_offset"].clone(), e["unmapped"]["time_inferred"].clone())
}

/// [D] table 1.
#[test]
fn the_suggested_date_formats() {
    let none = Value::Null;
    for (format, written, ms, offset, inferred) in [
        ("MMM dd yyyy HH:mm:ss", "Jun 06 2015 16:07:36", 1_433_606_856_000_i64, none.clone(), json!(["timezone"])),
        ("MMM dd yyyy HH:mm:ss.SSS", "Jun 06 2015 16:07:36.300", 1_433_606_856_300, none.clone(), json!(["timezone"])),
        ("MMM dd yyyy HH:mm:ss.SSS z", "Jun 06 2015 02:07:36.300 GMT", 1_433_556_456_300, json!(0), none.clone()),
    ] {
        let text = format!("devTime={written}\tdevTimeFormat={format}");
        assert_eq!(time(&text), (json!(ms), offset, inferred), "{format}");
        let e = with(&text);
        assert_eq!(e["metadata"]["original_time"], written);
        // The format has no place in OCSF, and the time cannot be read without it.
        assert_eq!(e["unmapped"]["attributes"], json!({"devTimeFormat": format}));
    }
}

const TEN: i64 = 1_798_192_800_000; // 2026-12-25T10:00:00Z

/// [J] the pattern letters.
#[test]
fn other_date_formats() {
    for (format, written, ms) in [
        ("yyyy-MM-dd HH:mm:ss Z", "2026-12-25 15:30:00 +0530", TEN),
        ("yyyy-MM-dd'T'HH:mm:ss.SSSX", "2026-12-25T10:00:00.250Z", TEN + 250),
        ("yyyy-MM-dd'T'HH:mm:ssXXX", "2026-12-25T02:00:00-08:00", TEN),
        ("yyyy-MM-dd'T'HH:mm:ssX", "2026-12-25T02:00:00-08", TEN),
        ("EEE MMM dd HH:mm:ss zzz yyyy", "Fri Dec 25 10:00:00 UTC 2026", TEN),
        // Text is read in both forms and in any case, numbers in any length.
        ("EEEE, d MMMM yyyy H:m:s z", "fri, 25 dec 2026 10:0:0 GMT", TEN),
        ("EEE, dd MMM yyyy HH:mm z", "Friday, 25 December 2026 10:00 GMT", TEN),
        ("MM/dd/yyyy hh:mm:ss a z", "12/25/2026 10:00:00 AM GMT", TEN),
        ("M/d/yy h:mm a z", "12/25/26 10:00 pm GMT", TEN + 12 * 3_600_000),
        ("M/d/yy h:mm a z", "12/25/26 12:00 AM GMT", TEN - 10 * 3_600_000),
        ("K:mm a dd.MM.yyyy z", "0:30 PM 25.12.2026 GMT", TEN + 9_000_000),
        ("kk:mm dd.MM.yyyy z", "24:00 25.12.2026 GMT", TEN - 10 * 3_600_000),
        // The letters give the length only where two numbers touch.
        ("yyyyMMddHHmmssz", "20261225100000GMT", TEN),
        ("yyMMdd HHmmss z", "261225 100000 GMT", TEN),
        // 80 years back and 20 ahead.
        ("dd/MM/yy HH:mm:ss z", "25/12/99 10:00:00 GMT", 946_116_000_000),
        // More than milliseconds. Java would add 250000 of them.
        ("yyyy-MM-dd HH:mm:ss.SSSSSS z", "2026-12-25 10:00:00.250000 GMT", TEN + 250),
        // Java rejects an unquoted T, but it can only mean one thing.
        ("yyyy-MM-ddTHH:mm:ss.SSSZ", "2026-12-25T10:00:00.250+0000", TEN + 250),
        ("yyyy 'at' MM''dd HH:mm z", "2026 at 12'25 10:00 GMT", TEN),
        ("yyyy-MM-dd hh:mm:ss aX", "2026-12-25 10:00:00 AMZ", TEN),
        ("d MMM yyyy 'o''clock:' HH:mm z", "25 Dec 2026 o'clock: 10:00 GMT", TEN),
        ("yyyy-MM-dd HH:mm:ss z", "2026-12-25 06:00:00 edt", TEN),
        ("MMM d yyyy HH:mm:ss z", "Dec  25 2026 10:00:00 GMT", TEN),
    ] {
        let (found, offset, inferred) = time(&format!("devTimeFormat={format}\tdevTime={written}"));
        assert_eq!((found, inferred), (json!(ms), Value::Null), "{format}");
        assert!(offset.is_i64());
    }
    // What the format leaves out is inferred as everywhere else.
    assert_eq!(
        time("devTime=Dec 25 10:00:00\tdevTimeFormat=MMM dd HH:mm:ss"),
        (json!(TEN), Value::Null, json!(["year", "timezone"]))
    );
    assert_eq!(time("devTime=2026-12-25 10:00:00 IST\tdevTimeFormat=yyyy-MM-dd HH:mm:ss z").2, json!(["timezone"]));
    let zone = logsmelt_core::Zone::parse("+05:30").unwrap();
    let line = "LEEF:1.0|a|b|1|id|devTime=2026-12-25 15:30:00\tdevTimeFormat=yyyy-MM-dd HH:mm:ss";
    assert_eq!(event_with(line.as_bytes(), &Options { zone, ..leef() })["time"], TEN);
}

/// [A] `devTime`: 10 or 13 digits need no format.
#[test]
fn epoch_times() {
    let none = Value::Null;
    assert_eq!(time("devTime=1798192800"), (json!(TEN), none.clone(), none.clone()));
    assert_eq!(time("devTime=1798192800250"), (json!(TEN + 250), none.clone(), none.clone()));
    // A format that fits wins: this is ten digits too.
    assert_eq!(time("devTime=2612251000\tdevTimeFormat=yyMMddHHmm"), (json!(TEN), none.clone(), json!(["timezone"])));
    assert_eq!(time("devTime=1798192800\tdevTimeFormat=MMM dd yyyy HH:mm:ss").0, TEN);
}

/// [A] `devTime` counts even if the syslog header has a time, which is the fallback.
#[test]
fn an_unreadable_time_is_kept_and_flagged() {
    for (written, format) in [
        // "Otherwise, the devTime and devTimeFormat keys must be used together".
        ("Jun 06 2015 16:07:36", ""),
        ("179819280", ""),
        ("17981928000", ""),
        ("2026-02-30 10:00:00", "yyyy-MM-dd HH:mm:ss"),
        ("2026-12-25 24:00:00", "yyyy-MM-dd HH:mm:ss"),
        ("2026-12-25 10:60:00", "yyyy-MM-dd HH:mm:ss"),
        ("2026-12-25 10:00:75", "yyyy-MM-dd HH:mm:ss"),
        ("2026-12-25 10:00:00 x", "yyyy-MM-dd HH:mm:ss"),
        ("2026-12-25 10:00", "yyyy-MM-dd HH:mm:ss"),
        ("avril 09 2014 12:30:55", "MMM dd yyyy HH:mm:ss"),
        // Morning or evening is not said.
        ("2026-12-25 10:00:00", "yyyy-MM-dd hh:mm:ss"),
        ("2026-12-25 13:00:00 PM", "yyyy-MM-dd hh:mm:ss a"),
        ("2026-12-25", "yyyy-MM-dd"),
        ("10:00:00", "HH:mm:ss"),
        // The 2nd at 02:12 or the 20th at 21:20.
        ("2026/12/20212040", "yyyy/M/dHHmmss"),
        // Week year, day in year, and a letter that means nothing.
        ("2026-12-25 10:00:00", "YYYY-MM-dd HH:mm:ss"),
        ("2026-12-25 10:00:00", "yyyy-MM-DD HH:mm:ss"),
        ("2026-12-25 10:00:00", "yyyy-MM-dd HH:mm:ss'"),
        ("2026-12-25b10:00:00", "yyyy-MM-ddbHH:mm:ss"),
        ("99999999999999999999-12-25 10:00:00", "yyyy-MM-dd HH:mm:ss"),
    ] {
        let format = if format.is_empty() { String::new() } else { format!("\tdevTimeFormat={format}") };
        let e = parsed(&format!("Dec 24 09:00:00 fw1 LEEF:1.0|a|b|1|id|devTime={written}{format}"));
        assert_eq!(e["metadata"]["original_time"], "Dec 24 09:00:00", "{written} {format}");
        assert_eq!(e["unmapped"]["attributes"]["devTime"], written);
        assert_eq!(warnings(&e), json!(["unreadable_time"]));
    }
    assert_eq!(warnings(&with("devTime=")), Value::Null);
    assert_eq!(with("a=b")["unmapped"]["time_inferred"], json!(["time"]));
}

/// The rule for CEF: two ends, and a port or an IP protocol.
#[test]
fn which_events_are_network_activity() {
    let class = |text: &str| with(text)["class_uid"].clone();
    assert_eq!(class("src=10.0.0.1\tdst=10.0.0.2\tdstPort=443"), 4001);
    assert_eq!(class("src=2001:db8::1\tdst=10.0.0.2\tproto=TCP"), 4001);
    for base in [
        "",
        "src=10.0.0.1\tdst=10.0.0.2",
        "src=10.0.0.1\tsrcPort=1\tproto=6",
        "src=10.0.0.1\tdst=host\tdstPort=1",
        "src=10.0.0.1\tdst=10.0.0.2\tdstPort=65536",
        "src=10.0.0.1\tdst=10.0.0.2\tproto=HTTPS",
        "srcPreNAT=10.0.0.1\tdstPreNAT=10.0.0.2\tdstPreNATPort=1",
        "isLoginEvent=true\tusrName=alice",
    ] {
        let e = with(base);
        assert_eq!((&e["class_uid"], &e["type_uid"]), (&json!(0), &json!(0)), "{base}");
        assert_eq!((e.get("src_endpoint"), e.get("dst_endpoint"), e.get("connection_info")), (None, None, None));
    }
    let e = with(
        "src=10.0.0.1\tdst=10.0.0.2\tsrcPort=0\tdstPort=53\tproto=17\tsrcBytes=10\tdstBytes=20\turl=http://x/?a=1&b=2",
    );
    assert_eq!(e["src_endpoint"], json!({"ip": "10.0.0.1", "port": 0}));
    assert_eq!(e["connection_info"], json!({"protocol_num": 17, "protocol_name": "udp", "direction_id": 0}));
    // [A] describes srcBytes as from the source and dstBytes as to the destination,
    // which is the same direction, so neither is mapped.
    assert_eq!(e["unmapped"]["attributes"], json!({"srcBytes": "10", "dstBytes": "20", "url": "http://x/?a=1&b=2"}));
    assert_eq!(warnings(&e), Value::Null);
}

/// [K] "Event attribute keys and values can appear one time only in each payload."
#[test]
fn repeated_keys_are_not_trusted() {
    let e = with("src=10.0.0.1\tdst=10.0.0.2\tdstPort=1\tmsg=hello\tsrc=6.6.6.6\tusrName=a\tusrName=b");
    assert_eq!((&e["class_uid"], &warnings(&e), e.get("actor")), (&json!(0), &json!(["ambiguous_fields"]), None));
    assert_eq!(
        e["unmapped"]["attributes"],
        json!({"src": ["10.0.0.1", "6.6.6.6"], "dst": "10.0.0.2", "dstPort": "1", "msg": "hello", "usrName": ["a", "b"]})
    );
}

/// [K] allows a space in a key, also before the equals sign.
#[test]
fn keys_and_values() {
    assert_eq!(
        attributes("file name=a.gif\tfull name =b.gif\t c=d"),
        json!({"file name": "a.gif", "full name": "b.gif", "c": "d"})
    );
    // LEEF has no escapes, so nothing is undone.
    let e = with(r"path=C:\new\x=1	usrName=CORP\alice	empty=");
    assert_eq!(e["unmapped"]["attributes"], json!({"path": r"C:\new\x=1", "empty": ""}));
    assert_eq!((&e["actor"]["user"]["name"], warnings(&e)), (&json!(r"CORP\alice"), Value::Null));
    // A key in the log cannot replace a field of ours.
    let e = with("parse_warnings=x\ttime_inferred=z\tattributes=y");
    assert_eq!(e["unmapped"]["attributes"], json!({"parse_warnings": "x", "time_inferred": "z", "attributes": "y"}));
    assert_eq!(e["unmapped"]["time_inferred"], json!(["time"]));
}

/// [K] "Incorrect: usrName=Joe<tab>Smith". The rest can only belong to that value.
#[test]
fn a_separator_inside_a_value() {
    let e = with("msg=one\ttwo\t\tthree\tusrName=Joe\t=Smith\tk=v");
    assert_eq!(e["unmapped"]["attributes"], json!({"msg": "one\ttwo\t\tthree", "k": "v"}));
    assert_eq!((&e["actor"]["user"]["name"], warnings(&e)), (&json!("Joe\t=Smith"), json!(["unclear_separator"])));
    let e = with("free text\tk=v");
    assert_eq!(
        (&e["unmapped"]["extra_fields"], &e["unmapped"]["attributes"]),
        (&json!("free text"), &json!({"k": "v"}))
    );
    assert_eq!(warnings(&e), json!(["unclear_separator"]));
}

/// rsyslog writes a tab it receives as `#011` unless told otherwise.
/// https://docs.rsyslog.com/doc/rainerscript/global.html, parser.escapeControlCharacterTab
#[test]
fn tabs_that_rsyslog_escaped() {
    let e = with("src=10.0.0.1#011dst=10.0.0.2#011dstPort=22#011msg=a b#011");
    assert_eq!((&e["class_uid"], &e["unmapped"]["attributes"]), (&json!(4001), &json!({"msg": "a b"})));
    assert_eq!(warnings(&e), json!(["unclear_separator"]));
    let e = parsed("LEEF:2.0|v|p|1|id|x09|a=1#011b=2");
    assert_eq!(e["unmapped"]["attributes"], json!({"a": "1", "b": "2"}));
    // With a real tab in the line, or another separator, it is only text.
    let e = with("usrName=x#011src=6.6.6.6\tk=v");
    assert_eq!((&e["actor"]["user"]["name"], warnings(&e)), (&json!("x#011src=6.6.6.6"), Value::Null));
    assert_eq!(
        parsed("LEEF:2.0|v|p|1|id|^|a=1#011b=2^c=3")["unmapped"]["attributes"],
        json!({"a": "1#011b=2", "c": "3"})
    );
}

/// Copied from a web page or sent by a product that uses spaces. A space cannot be
/// told from one inside a value, so nothing is split.
#[test]
fn attributes_separated_by_something_else() {
    for text in ["src=192.0.2.0 dst=172.50.123.1 sev=5", "msg=a b=c"] {
        let e = with(text);
        let (key, value) = text.split_once('=').unwrap();
        assert_eq!((&e["class_uid"], &e["unmapped"]["attributes"]), (&json!(0), &json!({key: value})));
        assert_eq!(warnings(&e), json!(["unclear_separator"]));
    }
    let e = parsed("LEEF:2.0|v|p|1|id|^|src=10.0.0.1\tdst=10.0.0.2");
    assert_eq!(warnings(&e), json!(["unclear_separator"]));
    for clear in ["msg=a b c", "url=http://x/?a=1&b=2", "msg=a =b"] {
        assert_eq!(warnings(&with(clear)), Value::Null, "{clear}");
    }
}
