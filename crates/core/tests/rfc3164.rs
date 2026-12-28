//! RFC 3164. Section numbers below refer to it.
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn syslog3164() -> Options {
    Options { format: Some(Format::Syslog3164), ..options() }
}

fn parsed(line: &str) -> Value {
    event_with(line.as_bytes(), &syslog3164())
}

fn detected(line: &str) -> Option<Format> {
    detect(&Line::new(line.as_bytes()))
}

#[test]
fn section_5_4_example_1() {
    let e = parsed("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8");
    assert_eq!(e["class_uid"], 0);
    assert_eq!(e["time"], 1_791_756_855_000_i64); // 2026-10-11T22:14:15Z
    assert_eq!(e["unmapped"], json!({"time_inferred": ["year", "timezone"]}));
    assert_eq!((&e["metadata"]["log_facility_id"], &e["severity_id"]), (&json!(4), &json!(5)));
    assert_eq!(e["device"]["hostname"], "mymachine");
    assert_eq!(e["metadata"]["log_provider"], "su");
    assert_eq!(e["message"], "'su root' failed for lonvick on /dev/pts/8");
}

#[test]
fn section_5_4_example_2() {
    // The original has no priority or time, so nothing says it is syslog.
    assert_eq!(reason_with(b"Use the BFG!", &syslog3164()), Reason::MissingHeader);
    // As relayed.
    let e = event("<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!");
    assert_eq!(e["time"], 1_770_312_738_000_i64);
    assert_eq!(e["device"], json!({"ip": "10.0.0.99", "type_id": 0}));
    assert_eq!(e["message"], "Use the BFG!");
}

#[test]
fn section_5_4_example_3() {
    let e = parsed("<165>Aug 24 05:34:00 CST 1987 mymachine myproc[10]: %% It's time to make the do-nuts.");
    // "The HOSTNAME field would be construed to be "CST" and the beginning of the
    // MSG part would be "1987"."
    assert_eq!(e["time"], 1_787_549_640_000_i64);
    assert_eq!(e["device"]["hostname"], "CST");
    assert_eq!(e["message"], "1987 mymachine myproc[10]: %% It's time to make the do-nuts.");
}

#[test]
fn section_4_3_2_priority_without_a_valid_time() {
    // Section 5.4 example 4, then a device that sends no time, then a bad date.
    for content in [
        "1990 Oct 22 10:52:01 TZ-6 scapegoat.dmz.example.org 10.1.2.3 sched[0]: That's All Folks!",
        "link down",
        "Feb 30 10:00:00 web1 app: x",
    ] {
        // "MUST add a TIMESTAMP ... The remainder of the received packet MUST be
        // treated as the CONTENT field".
        let e = parsed(&format!("<0>{content}"));
        assert_eq!(e["message"], content);
        assert_eq!(e["time"], NOW_MS);
        assert_eq!(e["unmapped"], json!({"time_inferred": ["time"]}));
        assert_eq!(e["severity_id"], 6);
        assert!(e.get("device").is_none());
    }
    // A priority alone is not enough to be sure that it is syslog.
    assert_eq!(reason_with(b"<0>link down", &options()), Reason::UnknownFormat);
    assert_eq!(reason_with(b"<0>1990 Oct 22 10:52:01 TZ-6 host app: x", &options()), Reason::UnknownFormat);
    // With a time and a host in their places it is, even if there is no such day.
    let e = event("<0>Feb 30 10:00:00 web1 app: x");
    assert_eq!(e["unmapped"], json!({"time_inferred": ["time"]}));
}

#[test]
fn section_4_3_3_unidentifiable_priority() {
    for line in ["<00>Oct 11 22:14:15 web1 app: x", "<192>Oct 11 22:14:15 web1 app: x", "<1234>x", "<34 x"] {
        assert_eq!(reason_with(line.as_bytes(), &syslog3164()), Reason::MissingHeader, "{line}");
    }
}

#[test]
fn files_without_a_priority_are_read_too() {
    // What syslogd, rsyslog and journald's forwarder leave in /var/log/messages.
    let e = parsed("Dec 25 10:00:00 web1 kernel: usb 1-1: new high-speed USB device number 2");
    assert_eq!(e["severity_id"], 0);
    assert_eq!(e["metadata"]["log_provider"], "kernel");
    assert_eq!(e["message"], "usb 1-1: new high-speed USB device number 2");
    let e = parsed("2026-12-25T10:00:00.123456+05:30 web1 systemd[1]: Started cron.service.");
    assert_eq!(e["unmapped"], json!({"pid": "1"}));
    assert_eq!(reason_with(b"Dec 32 10:00:00 web1 kernel: x", &syslog3164()), Reason::BadTimestamp);
}

#[test]
fn sshd_messages_get_their_own_classes() {
    let e = parsed("<38>Dec 25 10:00:00 web1 sshd[7]: Failed password for root from 203.0.113.9 port 4711 ssh2");
    assert_eq!((&e["class_uid"], &e["src_endpoint"]["ip"]), (&json!(3002), &json!("203.0.113.9")));
}

#[test]
fn detection_accepts_only_what_the_rfc_describes() {
    for line in [
        "<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!",
        "<30>2026-12-25T10:00:00.123456+05:30 web1 systemd[1]: Started cron.service.",
        "Dec 25 10:00:00 web1 kernel: usb 1-1: new device",
    ] {
        assert_eq!(detected(line), Some(Format::Syslog3164), "{line}");
    }
    for line in [
        // An ISO time, a word and a "name:" is also how many applications log.
        "2026-12-25T10:00:00.123456+00:00 INFO server: started",
        "2026-12-25T10:00:00Z INFO worker[12]: started",
        // No tag, no priority.
        "Dec 25 10:00:00 something happened",
        "Dec 25 10:00:00 kernel: no host",
        "Dec 25 10:00:00 [error] core: x",
        "<34>hello",
    ] {
        assert_eq!(detected(line), None, "{line}");
    }
    // rsyslog's own file format, from programs that only a system log has.
    for line in [
        "2026-12-25T10:00:00.123456+00:00 web1 kernel: usb 1-1: new device",
        "2026-12-25T10:00:00.123456+05:30 web1 systemd[1]: Started cron.service.",
        "2026-12-25T10:00:00.123456+00:00 web1 rsyslogd: [origin software=\"rsyslogd\"] start",
        "2026-12-25T10:00:00.123456+00:00 web1 CRON[7]: (root) CMD (true)",
    ] {
        assert_eq!(detected(line), Some(Format::Syslog3164), "{line}");
    }
    for line in [
        "2026-12-25T10:00:00.123456+00:00 INFO kernel: started",
        "2026-12-25T10:00:00.123456+00:00 warning systemd[1]: started",
        "2026-12-25T10:00:00.123+00:00 web1 kernel: started",
        "2026-12-25T10:00:00.123456Z web1 kernel: started",
        "2026-12-25T10:00:00.123456+00:00 kernel: started",
        "2026-12-25T10:00:00.123456+00:00 web1 systemd: started",
        "2026-12-25T10:00:00.123456+00:00 web1 server[7]: started",
        "2026-12-25T10:00:00.123456+00:00 INFO login: started",
    ] {
        assert_eq!(detected(line), None, "{line}");
    }
    assert_eq!(detected("2026-12-25T10:00:00.123456+00:00 web1 login[7]: ROOT LOGIN ON tty1"), Some(Format::AuthLog));
    // auth.log lines keep their own name.
    assert_eq!(detected("<38>Dec 25 10:00:00 web1 sshd[7]: anything"), Some(Format::AuthLog));
}
