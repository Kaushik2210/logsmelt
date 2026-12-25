//! Any bytes as a file, gzip included: limits hold and every line is counted once.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Limits, Reader};
use std::io::Cursor;

fuzz_target!(|input: (u8, u16, &[u8])| {
    let (max_line, max_total, data) = input;
    let limits = Limits { max_line_bytes: usize::from(max_line), max_decompressed_bytes: u64::from(max_total), max_fields: 1024 };
    let mut reader = Reader::new(Cursor::new(data.to_vec()), limits).expect("memory cannot fail");
    let mut previous = 0;
    let mut total = 0;
    let mut stopped = false;
    while let Some(batch) = reader.next_batch().expect("memory cannot fail") {
        assert!(!stopped, "nothing may follow a stop");
        for line in &batch.lines {
            assert!(line.number > previous);
            previous = line.number;
            assert!(batch.bytes(line).len() <= usize::from(max_line));
            assert!(!batch.bytes(line).contains(&b'\n'));
        }
        total += batch.lines.len() as u64 + batch.blank_lines;
        stopped = batch.stop.is_some();
        assert!(batch.stop.is_none() || data.starts_with(&[0x1f, 0x8b]));
        let _ = batch.detect();
    }
    if !data.starts_with(&[0x1f, 0x8b]) {
        let newlines = data.iter().filter(|b| **b == b'\n').count() as u64;
        let unfinished = u64::from(data.last().is_some_and(|b| *b != b'\n'));
        assert_eq!(total, newlines + unfinished);
    }
});
