//! Any bytes as one line: no panic, valid JSON, nothing lost, detection agrees.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Format, Line, Options, Outcome, detect, parse_line};

fuzz_target!(|data: &[u8]| {
    let line = Line::new(data);
    let mut options = Options::new(1_798_200_000_000);
    let automatic = matches!(parse_line(&line, &options), Outcome::Event(_));
    options.format = Some(Format::AuthLog);
    let explicit = parse_line(&line, &options);
    // Whatever is accepted without being told the format is accepted with it.
    assert!(!automatic || (matches!(explicit, Outcome::Event(_)) && detect(&line).is_some()));
    if let Outcome::Event(event) = explicit {
        let mut out = Vec::new();
        event.write_json(&mut out);
        assert!(!out.iter().any(|b| *b < 0x20 || *b == 0x7f));
        let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(value["raw_data"].as_str(), Some(line.text()));
        assert_eq!(value["type_uid"].as_i64(), Some(event.class.uid() * 100 + event.activity_id));
    }
});
