//! RFC 5424. Section numbers below refer to it.
mod common;
use common::*;
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn syslog5424() -> Options {
    Options { format: Some(Format::Syslog5424), ..options() }
}

fn parsed(line: &str) -> Value {
    event_with(line.as_bytes(), &syslog5424())
}

/// The line with everything but the structured data and message filled in.
fn with_data(data_and_message: &str) -> Value {
    parsed(&format!("<165>1 2003-10-11T22:14:15.003Z web1 app 7 ID47 {data_and_message}"))
}

fn reason(line: &str) -> Reason {
    reason_with(line.as_bytes(), &syslog5424())
}

#[test]
fn section_6_5_example_1() {
    let line = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \u{feff}'su root' failed for lonvick on /dev/pts/8";
    let e = parsed(line);
    assert_eq!((&e["class_uid"], &e["type_uid"]), (&json!(0), &json!(0)));
    assert_eq!(e["time"], 1_065_910_455_003_i64);
    assert_eq!(e["timezone_offset"], 0);
    // Facility 4, severity 2 (critical).
    assert_eq!(e["metadata"]["log_facility_id"], 4);
    assert_eq!(e["severity_id"], 5);
    assert_eq!(e["metadata"]["log_version"], "1");
    assert_eq!(e["metadata"]["log_provider"], "su");
    assert_eq!(e["device"]["hostname"], "mymachine.example.com");
    assert_eq!(e["unmapped"], json!({"msgid": "ID47"}));
    // The BOM only marks the encoding, so it is not part of the message.
    assert_eq!(e["message"], "'su root' failed for lonvick on /dev/pts/8");
    assert_eq!(e["raw_data"], line);
}

#[test]
fn section_6_5_example_2() {
    let e =
        parsed("<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.");
    assert_eq!(e["time"], 1_061_727_255_000_i64);
    assert_eq!(e["timezone_offset"], -420);
    // Facility 20, severity 5 (notice).
    assert_eq!(e["metadata"]["log_facility"], "local4");
    assert_eq!(e["severity_id"], 2);
    // "did not know its FQDN and used one of its IPv4 addresses instead"
    assert_eq!(e["device"], json!({"ip": "192.0.2.1", "type_id": 0}));
    assert_eq!(e["unmapped"], json!({"pid": "8710"}));
    assert_eq!(e["message"], "%% It's time to make the do-nuts.");
}

#[test]
fn section_6_5_examples_3_and_4() {
    let head = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47";
    let first = r#"[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"]"#;
    let example = json!({"iut": "3", "eventSource": "Application", "eventID": "1011"});
    let e = parsed(&format!("{head} {first} \u{feff}An application event log entry..."));
    assert_eq!(e["message"], "An application event log entry...");
    assert_eq!(e["unmapped"]["structured_data"], json!({"exampleSDID@32473": example}));
    // Structured data only, and no message.
    let e = parsed(&format!("{head} {first}[examplePriority@32473 class=\"high\"]"));
    assert_eq!(e["message"], "");
    assert_eq!(
        e["unmapped"]["structured_data"],
        json!({"exampleSDID@32473": example, "examplePriority@32473": {"class": "high"}})
    );
    assert!(e["unmapped"].get("parse_warnings").is_none());
}

#[test]
fn section_6_2_3_1_timestamps() {
    let time = |stamp: &str| parsed(&format!("<34>1 {stamp} web1 app - - - x"));
    assert_eq!(time("1985-04-12T23:20:50.52Z")["time"], 482_196_050_520_i64);
    assert_eq!(time("1985-04-12T19:20:50.52-04:00")["time"], 482_196_050_520_i64);
    // Example 5 is invalid because it has nine digits. Many programs write that
    // anyway and the meaning is clear, so it is read and flagged.
    let e = time("2003-08-24T05:14:15.000000003-07:00");
    assert_eq!(e["time"], 1_061_727_255_000_i64);
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["nonstandard_header"]));
    // "T" and "Z" must be upper case, "T" is required.
    for bad in ["2003-10-11t22:14:15Z", "2003-10-11T22:14:15z", "2003-10-11 22:14:15Z", "2003-02-30T00:00:00Z"] {
        assert_eq!(reason(&format!("<34>1 {bad} web1 app - - - x")), Reason::BadTimestamp, "{bad}");
    }
}

#[test]
fn nil_values_are_left_out_and_a_missing_time_is_flagged() {
    // Section 6.2.3: a sender without a clock must send "-". OCSF needs a time, so
    // the reference is used and marked.
    let e = parsed("<34>1 - - - - - -");
    assert_eq!(e["time"], NOW_MS);
    assert_eq!(e["unmapped"], json!({"time_inferred": ["time"]}));
    assert!(e["metadata"].get("original_time").is_none());
    assert!(e["metadata"].get("log_provider").is_none());
    assert!(e.get("device").is_none());
    assert_eq!(e["message"], "");
}

#[test]
fn section_6_3_3_escapes() {
    let e = with_data(r#"[a@1 q="say \"hi\"" b="c:\\x" c="[1\]" d="\n \z"] m"#);
    // An unknown escape keeps its backslash.
    assert_eq!(
        e["unmapped"]["structured_data"]["a@1"],
        json!({"q": "say \"hi\"", "b": "c:\\x", "c": "[1]", "d": "\\n \\z"})
    );
    assert_eq!(e["message"], "m");
}

#[test]
fn a_repeated_parameter_keeps_every_value() {
    // Section 6.3.3: "An SD-PARAM MAY be repeated multiple times".
    let e = with_data(r#"[origin ip="192.0.2.1" software="x" ip="192.0.2.129"][empty@1]"#);
    assert_eq!(
        e["unmapped"]["structured_data"],
        json!({"origin": {"ip": ["192.0.2.1", "192.0.2.129"], "software": "x"}, "empty@1": {}})
    );
}

#[test]
fn a_repeated_element_is_flagged_and_loses_nothing() {
    // Section 6.3.2: "The same SD-ID MUST NOT exist more than once".
    let e = with_data(r#"[a@1 x="1"][b@1 y="2"][a@1 x="3"] m"#);
    assert_eq!(e["unmapped"]["structured_data"], json!({"a@1": {"x": ["1", "3"]}, "b@1": {"y": "2"}}));
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["nonstandard_header"]));
}

#[test]
fn section_6_3_5_examples_3_and_4() {
    // "] [": the second element is part of the message.
    let e = with_data(r#"[a@1 x="1"] [b@1 y="2"]"#);
    assert_eq!(e["unmapped"]["structured_data"], json!({"a@1": {"x": "1"}}));
    assert_eq!(e["message"], r#"[b@1 y="2"]"#);
    // "[ ": invalid.
    let e = with_data(r#"[ a@1 x="1"] m"#);
    assert_eq!(e["message"], r#"[ a@1 x="1"] m"#);
}

#[test]
fn malformed_structured_data_becomes_message_text() {
    // Section 6.3: "A collector MAY ignore malformed STRUCTURED-DATA elements".
    // Section 6.1: truncation can cut it off anywhere.
    for data in [
        r#"[a@1 x="1"#,
        r#"[a@1 x="1\"#,
        r#"[a@1 x="1""#,
        r#"[a@1 x=1]"#,
        r#"[a@1 x]"#,
        r#"[a@1 ="1"]"#,
        r#"[a@1  x="1"]"#,
        r#"[a@1 x="1" ]"#,
        r#"[a@1 x="1"y="2"]"#,
        r#"[]"#,
        r#"[a@1 x="1"][b"#,
        r#"[a@1 x="1"]m"#,
        "-m",
        "hello",
    ] {
        let e = with_data(data);
        assert_eq!(e["message"], data);
        assert_eq!(e["unmapped"]["parse_warnings"], json!(["malformed_structured_data"]), "{data}");
        assert!(e["unmapped"].get("structured_data").is_none(), "{data}");
    }
}

#[test]
fn tz_known_0_means_the_offset_is_a_guess() {
    // Section 7.1.1.
    let e = with_data(r#"[timeQuality tzKnown="0" isSynced="1"] m"#);
    assert_eq!(e["unmapped"]["time_inferred"], json!(["timezone"]));
    let e = with_data(r#"[timeQuality tzKnown="1"] m"#);
    assert!(e["unmapped"].get("time_inferred").is_none());
}

#[test]
fn header_errors_say_what_is_wrong() {
    assert_eq!(reason("hello"), Reason::MissingHeader);
    // PRIVAL is at most 191 and has no leading zeros (section 6.2.1).
    for priority in ["<192>", "<034>", "<00>", "<>", "<-1>", ""] {
        assert_eq!(reason(&format!("{priority}1 - - - - - -")), Reason::MissingHeader, "{priority}");
    }
    assert_eq!(parsed("<0>1 - - - - - -")["severity_id"], 6);
    // A new version may move the fields (section 6.2.2).
    assert_eq!(reason("<34>2 - - - - - -"), Reason::UnsupportedVersion);
    // Cut short, or an empty field.
    for line in ["<34>1", "<34>1 -", "<34>1 - web1 app -", "<34>1 - web1 app - -", "<34>1 -  app - - - m"] {
        assert_eq!(reason(line), Reason::MissingHeader, "{line}");
    }
}

#[test]
fn oversized_or_non_ascii_names_are_kept_and_flagged() {
    let app = "a".repeat(49); // APP-NAME is at most 48 characters
    let e = parsed(&format!("<34>1 - web1 {app} - - - m"));
    assert_eq!(e["metadata"]["log_provider"], app.as_str());
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["nonstandard_header"]));
    let e = parsed("<34>1 - caf\u{e9} app - - - m");
    assert_eq!(e["device"]["hostname"], "caf\u{e9}");
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["nonstandard_header"]));
}

#[test]
fn a_process_id_that_is_not_a_number_is_kept_under_its_own_name() {
    let e = parsed("<34>1 - web1 postfix 4F1A2B TCPIN - m");
    assert_eq!(e["unmapped"], json!({"procid": "4F1A2B", "msgid": "TCPIN", "time_inferred": ["time"]}));
}

#[test]
fn too_many_parameters_is_an_error() {
    let line = format!("<34>1 - web1 app - - [a@1{}] m", r#" x="1""#.repeat(5));
    let options = |max_fields| Options { max_fields, ..syslog5424() };
    assert_eq!(event_with(line.as_bytes(), &options(5))["message"], "m");
    assert_eq!(reason_with(line.as_bytes(), &options(4)), Reason::TooManyFields);
    // Empty elements count too, or they would get around the limit.
    let line = format!("<34>1 - web1 app - - {} m", "[a@1]".repeat(5));
    assert_eq!(reason_with(line.as_bytes(), &options(4)), Reason::TooManyFields);
    assert_eq!(options(0).max_fields, 0);
    assert_eq!(syslog5424().max_fields, 10_000);
}

#[test]
fn sshd_and_sudo_messages_get_their_own_classes() {
    // rsyslog's RSYSLOG_SyslogProtocol23Format keeps the space before the message.
    for space in ["", " "] {
        let e = event(&format!(
            "<38>1 2026-12-25T10:00:00Z web1 sshd 4242 - - {space}Failed password for root from 203.0.113.9 port 4711 ssh2"
        ));
        assert_eq!((&e["class_uid"], &e["status_id"]), (&json!(3002), &json!(2)));
        assert_eq!(e["src_endpoint"], json!({"ip": "203.0.113.9", "port": 4711}));
        assert_eq!(e["metadata"]["log_version"], "1");
    }
    let e = event("<86>1 2026-12-25T10:00:00Z web1 sudo - - -    al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id");
    assert_eq!((&e["class_uid"], &e["actor"]["user"]["name"]), (&json!(3002), &json!("al")));
}

#[test]
fn detection_needs_a_complete_header() {
    let detected = |line: &str| detect(&Line::new(line.as_bytes()));
    assert_eq!(detected("<34>1 - - - - - -"), Some(Format::Syslog5424));
    assert_eq!(detected("<34>1 2003-10-11T22:14:15Z h a - - [x@1] m"), Some(Format::Syslog5424));
    // Cut off on the way, as section 6.1 allows. The header still says what it is.
    let cut = r#"<34>1 2003-10-11T22:14:15Z h a - - [x@1 y="cut o"#;
    assert_eq!(detected(cut), Some(Format::Syslog5424));
    let e = event(cut);
    assert_eq!(e["time"], 1_065_910_455_000_i64);
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["malformed_structured_data"]));
    // Also in a file that is mostly the older format, where any text may follow the
    // priority: the time in the line must not be replaced by a guess.
    let mostly_old = Options { format: Some(Format::Syslog3164), mixed: true, ..options() };
    assert_eq!(event_with(cut.as_bytes(), &mostly_old)["time"], 1_065_910_455_000_i64);
    for line in ["<34>1 one two three four five six", "<34>1 - - - - -", "<34>2 - - - - - -", "1 - - - - - -"] {
        assert_eq!(detected(line), None, "{line}");
        assert_eq!(reason_with(line.as_bytes(), &options()), Reason::UnknownFormat);
    }
}

#[test]
fn a_line_that_does_not_fit_the_detected_format_is_checked_for_the_others() {
    let new = "<34>1 2026-12-25T10:00:00Z web1 app - - - x";
    let old = "Dec 25 10:00:00 web1 kernel: x";
    let named = |format, mixed| Options { format: Some(format), mixed, ..options() };
    assert_eq!(event_with(new.as_bytes(), &named(Format::Syslog3164, true))["metadata"]["log_version"], "1");
    assert_eq!(event_with(old.as_bytes(), &named(Format::Syslog5424, true))["metadata"]["log_provider"], "kernel");
    // Someone who names the format gets that format or an error.
    assert_eq!(reason_with(new.as_bytes(), &named(Format::Syslog3164, false)), Reason::MissingHeader);
    assert_eq!(reason_with(old.as_bytes(), &named(Format::Syslog5424, false)), Reason::MissingHeader);
    // If nothing fits, the first reason stays.
    assert_eq!(reason_with(b"hello", &named(Format::Syslog5424, true)), Reason::MissingHeader);
}
