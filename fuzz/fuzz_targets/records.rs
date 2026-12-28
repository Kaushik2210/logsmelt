//! Any text as the list of records in a CloudTrail file. If serde_json can read the
//! file, both must find the same records, however the data arrives.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Limits, Reader, Reason};
use serde_json::Value;
use std::io::{Cursor, Read};

/// Gives a few bytes at a time.
struct Drip(Cursor<Vec<u8>>, usize);

impl Read for Drip {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let size = buffer.len().min(self.1);
        self.0.read(&mut buffer[..size])
    }
}

type Records = (Vec<(u64, Vec<u8>)>, u64, Option<Reason>);

fn read(data: &str, step: usize) -> Records {
    let mut reader = Reader::new(Drip(Cursor::new(data.into()), step), Limits::default()).expect("memory cannot fail");
    let mut found = (Vec::new(), 0, None);
    while let Some(batch) = reader.next_batch().expect("memory cannot fail") {
        found.0.extend(batch.lines.iter().map(|line| (line.number, batch.bytes(line).to_vec())));
        found.1 += batch.blank_lines;
        found.2 = batch.stop.map(|stop| stop.reason);
    }
    found
}

fuzz_target!(|input: (u8, &str)| {
    let (step, list) = input;
    let file = format!("{{\"Records\" :\n[{list}]}}");
    let whole = read(&file, usize::MAX);
    assert_eq!(whole, read(&file, usize::from(step) + 1), "depends on how the data arrives");
    let (records, blank, stop) = whole;
    assert!(records.windows(2).all(|pair| pair[0].0 < pair[1].0));
    // With a second list, another reader would pick one of them.
    let Ok(Value::Object(theirs)) = serde_json::from_str::<Value>(&file) else { return };
    if theirs.len() > 1 || list.contains("Records") || list.contains('\\') && file.matches("\"Rec").count() > 1 {
        return;
    }
    let Some(theirs) = theirs["Records"].as_array() else { return };
    assert_eq!((blank, stop), (0, None));
    let ours: Vec<Value> =
        records.iter().map(|(_, text)| serde_json::from_slice(text).expect("a whole record")).collect();
    assert_eq!(&ours, theirs);
});
