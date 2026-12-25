//! Line headers and timestamps.
//!
//! RFC 3164 section 4.1.2: "Mmm dd hh:mm:ss", day padded with a space, no year
//! and no zone. rsyslog's file format drops the <PRI>. Debian 12 switched the
//! default to RFC 3339 timestamps (Debian 12 release notes, section 5.1).
mod common;
use common::*;
use logsmelt_core::{Options, Reason, Zone};
use serde_json::json;

const FAILED: &str = "Failed password for root from 203.0.113.9 port 4711 ssh2";

fn time_of(line: &str, options: &Options) -> i64 {
    event_with(line.as_bytes(), options)["time"].as_i64().unwrap()
}

#[test]
fn iso_timestamp_is_exact_and_not_marked_as_inferred() {
    let e = event(&format!("2026-12-25T10:00:00.123456+05:30 web1 sshd[1]: {FAILED}"));
    assert_eq!(e["time"], 1_798_173_000_123_i64); // 04:30:00.123Z
    assert_eq!(e["timezone_offset"], 330);
    assert_eq!(e["metadata"]["original_time"], "2026-12-25T10:00:00.123456+05:30");
    assert!(e["unmapped"].get("time_inferred").is_none());
}

#[test]
fn bsd_timestamp_infers_year_and_zone_and_says_so() {
    let e = event(&format!("Dec 25 10:00:00 web1 sshd[1]: {FAILED}"));
    assert_eq!(e["time"], 1_798_192_800_000_i64);
    assert_eq!(e["unmapped"]["time_inferred"], json!(["year", "timezone"]));
    assert_eq!(e["metadata"]["original_time"], "Dec 25 10:00:00");
    assert!(e.get("timezone_offset").is_none());
}

#[test]
fn bsd_date_after_the_reference_belongs_to_last_year() {
    // Dec 31 cannot be 2026 when the file was last written on Dec 25 2026.
    let line = format!("Dec 31 10:00:00 web1 sshd[1]: {FAILED}");
    assert_eq!(time_of(&line, &options()), 1_767_175_200_000); // 2025-12-31T10:00Z
}

#[test]
fn a_zone_ahead_of_utc_does_not_push_new_year_back_a_year() {
    // Reference is 2026-12-31T20:00Z, the host in UTC+9 already logs Jan 1.
    let options = Options::new(1_798_747_200_000);
    let line = format!("Jan  1 05:00:00 web1 sshd[1]: {FAILED}");
    assert_eq!(time_of(&line, &options), 1_798_779_600_000); // 2027-01-01T05:00Z
}

#[test]
fn leap_day_uses_the_last_leap_year() {
    let line = format!("Feb 29 00:00:00 web1 sshd[1]: {FAILED}");
    assert_eq!(time_of(&line, &options()), 1_709_164_800_000); // 2024-02-29
    let fixed = Options { year: Some(2026), ..authlog() };
    assert_eq!(reason_with(line.as_bytes(), &fixed), Reason::BadTimestamp);
}

#[test]
fn caller_supplied_year_and_zone_are_not_marked_as_inferred() {
    let options = Options { year: Some(2025), zone: Zone::parse("Asia/Kolkata").unwrap(), ..options() };
    let e = event_with(format!("Dec  5 10:00:00 web1 sshd[1]: {FAILED}").as_bytes(), &options);
    assert_eq!(e["time"], 1_764_909_000_000_i64); // 2025-12-05T04:30Z
    assert_eq!(e["timezone_offset"], 330);
    assert!(e["unmapped"].get("time_inferred").is_none());
}

#[test]
fn a_repeated_hour_at_the_end_of_summer_time_is_flagged() {
    let options = Options { year: Some(2025), zone: Zone::parse("Europe/Berlin").unwrap(), ..options() };
    let e = event_with(format!("Oct 26 02:30:00 web1 sshd[1]: {FAILED}").as_bytes(), &options);
    assert_eq!(e["unmapped"]["time_inferred"], json!(["dst"]));
}

#[test]
fn fixed_offsets_are_accepted_as_zones_and_nonsense_is_not() {
    assert!(Zone::parse("+05:30").is_some());
    assert!(Zone::parse("UTC").is_some());
    assert!(Zone::parse("Mars/Olympus").is_none());
    assert!(Zone::parse("+99:00").is_none());
}

#[test]
fn impossible_dates_are_errors() {
    for ts in ["Dec 32 10:00:00", "Foo 12 10:00:00", "Dec 25 25:00:00", "2026-13-01T00:00:00Z", "2026-12-25T10:00:00"] {
        let line = format!("{ts} web1 sshd[1]: {FAILED}");
        assert_eq!(reason_with(line.as_bytes(), &authlog()), Reason::BadTimestamp, "{ts}");
    }
}

#[test]
fn events_that_name_the_device_declare_the_host_profile() {
    // OCSF 1.10.0: `device` is part of the optional "host" profile, and a producer
    // lists the profiles it uses in metadata.profiles.
    let e = event(&format!("Dec 25 10:00:00 web1 sshd[1]: {FAILED}"));
    assert_eq!(e["device"]["hostname"], "web1");
    assert_eq!(e["metadata"]["profiles"], serde_json::json!(["host"]));
}

#[test]
fn priority_prefix_gives_facility_and_severity() {
    // RFC 3164 section 4.1.1: PRI = facility * 8 + severity. 38 = auth(4), info(6).
    let e = event(&format!("<38>Dec 25 10:00:00 web1 sshd[1]: {FAILED}"));
    assert_eq!(e["metadata"]["log_facility_id"], 4);
    assert_eq!(e["metadata"]["log_facility"], "auth");
    assert_eq!(e["severity_id"], 1);
    let none = event(&format!("Dec 25 10:00:00 web1 sshd[1]: {FAILED}"));
    assert_eq!(none["severity_id"], 0);
    assert!(none["metadata"].get("log_facility_id").is_none());
    // 23 * 8 + 7 = 191 is the highest legal value.
    assert_eq!(reason_with(b"<192>Dec 25 10:00:00 web1 sshd[1]: x", &authlog()), Reason::MissingHeader);
}

#[test]
fn unknown_messages_become_base_events_with_everything_kept() {
    let line = "Dec 25 10:00:00 web1 polkitd(authority=local)[812]: Registered Authentication Agent";
    let e = event_with(line.as_bytes(), &authlog());
    assert_eq!(e["class_uid"], 0);
    assert_eq!(e["type_uid"], 0);
    assert_eq!(e["message"], "Registered Authentication Agent");
    assert_eq!(e["raw_data"], line);
    assert_eq!(e["metadata"]["log_provider"], "polkitd(authority=local)");
    assert_eq!(e["unmapped"]["pid"], "812");
    assert_eq!(e["device"]["hostname"], "web1");
}

#[test]
fn lines_without_a_tag_or_host_still_parse() {
    let e = event_with(b"Dec 25 10:00:00 web1 last message repeated 2 times", &authlog());
    assert_eq!(e["message"], "last message repeated 2 times");
    let e = event(&format!("Dec 25 10:00:00 sshd[1]: {FAILED}"));
    assert_eq!(e["class_uid"], 3002);
    assert!(e.get("device").is_none());
}

#[test]
fn auto_detection_says_unknown_instead_of_guessing() {
    for line in [
        "2026-12-25T10:00:00Z web1 kernel: usb 1-1: new device",
        "203.0.113.9 - - [25/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 5",
        "CEF:0|a|b|1|2|sshd|3|",
        "sshd[1]: Failed password for root from 203.0.113.9 port 4711 ssh2",
        "hello",
    ] {
        assert_eq!(reason_with(line.as_bytes(), &options()), Reason::UnknownFormat, "{line}");
    }
}

#[test]
fn explicit_format_reports_what_is_missing() {
    assert_eq!(reason_with(b"hello", &authlog()), Reason::MissingHeader);
    assert_eq!(reason_with(b"", &authlog()), Reason::EmptyLine);
}
