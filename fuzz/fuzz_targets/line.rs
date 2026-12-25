//! Any bytes as one line in every format: no panic, valid JSON, nothing lost, and
//! detection never picks a format that then disagrees.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Event, Format, Line, Options, Outcome, detect, parse_line};

fn json(event: &Event<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    event.write_json(&mut out);
    out
}

fuzz_target!(|data: &[u8]| {
    let line = Line::new(data);
    let options = Options::new(1_798_200_000_000);
    if let Outcome::Event(automatic) = parse_line(&line, &options) {
        let format = detect(&line).expect("accepted without a format");
        let named = Options { format: Some(format), ..options.clone() };
        let Outcome::Event(named) = parse_line(&line, &named) else { panic!("{format:?} was detected but fails") };
        assert_eq!(json(&automatic), json(&named));
    }
    for format in Format::ALL {
        let Outcome::Event(event) = parse_line(&line, &Options { format: Some(format), ..options.clone() }) else {
            continue;
        };
        let out = json(&event);
        assert!(!out.iter().any(|b| *b < 0x20 || *b == 0x7f));
        let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(value["raw_data"].as_str(), Some(line.text()));
        assert_eq!(value["type_uid"].as_i64(), Some(event.class.uid() * 100 + event.activity_id));
    }
});
