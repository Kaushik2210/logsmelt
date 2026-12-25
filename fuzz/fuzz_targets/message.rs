//! Any text as the message of each program, so the fuzzer need not find the header.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Line, Options, Outcome, parse_line};

const PROGRAMS: [&str; 6] = ["sshd[1]", "sshd-session[1]", "sudo", "su[1]", "runuser", "CRON[1]"];

fuzz_target!(|input: (u8, &str)| {
    let (choice, message) = input;
    let program = PROGRAMS[usize::from(choice) % PROGRAMS.len()];
    let text = format!("2026-12-25T10:00:00Z web1 {program}: {message}");
    let line = Line::new(text.as_bytes());
    let mut options = Options::new(0);
    options.format = Some(logsmelt_core::Format::AuthLog);
    match parse_line(&line, &options) {
        Outcome::Event(event) => {
            let mut out = Vec::new();
            event.write_json(&mut out);
            serde_json::from_slice::<serde_json::Value>(&out).expect("valid JSON");
        }
        Outcome::Error(error) => assert_eq!(error.reason.code(), "embedded_newline"),
    }
});
