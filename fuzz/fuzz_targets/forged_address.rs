//! Whatever user name a client picks, the reported source is the real one or none.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Line, Options, Outcome, parse_line};

const REAL: &str = "203.0.113.9";

fuzz_target!(|input: (u8, &str)| {
    let (shape, name) = input;
    if name.contains('\n') {
        return;
    }
    let message = match shape % 9 {
        0 => format!("Failed password for invalid user {name} from {REAL} port 4711 ssh2"),
        1 => format!("Failed password for {name} from {REAL} port 4711 ssh2"),
        2 => format!("Invalid user {name} from {REAL} port 4711"),
        3 => format!("Connection closed by invalid user {name} {REAL} port 4711 [preauth]"),
        4 => format!("Disconnected from authenticating user {name} {REAL} port 4711"),
        5 => format!("Disconnecting invalid user {name} {REAL} port 4711: Too many authentication failures [preauth]"),
        6 => format!("error: maximum authentication attempts exceeded for {name} from {REAL} port 4711 ssh2 [preauth]"),
        7 => format!("Received disconnect from {REAL} port 4711:11: {name}"),
        _ => format!(
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={REAL}  user={name}"
        ),
    };
    let text = format!("2026-12-25T10:00:00Z web1 sshd[1]: {message}");
    let line = Line::new(text.as_bytes());
    let Outcome::Event(event) = parse_line(&line, &Options::new(0)) else {
        panic!("a well-formed line was refused: {text:?}");
    };
    assert!(event.src.ip.is_none_or(|ip| ip == REAL), "forged {:?} in {text:?}", event.src.ip);
    assert!(event.src.port.is_none_or(|port| port == 4711), "forged port in {text:?}");
    // Only the message whose own text is client-chosen may drop the address.
    assert!(shape % 9 == 5 || event.src.ip.is_some(), "address lost in {text:?}");
});
