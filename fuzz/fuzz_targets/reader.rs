//! Any bytes as a file, gzip included: limits hold and every line is counted once.
#![no_main]
use libfuzzer_sys::fuzz_target;
use logsmelt_core::{Limits, Reader, Reason};
use std::io::Cursor;

fuzz_target!(|input: (u8, u16, &[u8])| {
    let (max_line, max_total, data) = input;
    let limits = Limits {
        max_line_bytes: usize::from(max_line),
        max_record_bytes: usize::from(max_line),
        max_decompressed_bytes: u64::from(max_total),
        ..Limits::default()
    };
    // The records target covers these. Their number does not depend on newlines.
    let has_records = data.windows(9).any(|part| part == b"\"Records\"");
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
            assert!(has_records || !batch.bytes(line).contains(&b'\n') || data.starts_with(&[0x1f, 0x8b]));
        }
        total += batch.lines.len() as u64 + batch.blank_lines;
        stopped = batch.stop.is_some();
        let cut_short = batch.stop.as_ref().is_none_or(|stop| stop.reason == Reason::CutShort);
        assert!(data.starts_with(&[0x1f, 0x8b]) || batch.stop.is_none() || has_records && cut_short);
        let _ = batch.detect();
    }
    if !data.starts_with(&[0x1f, 0x8b]) && !has_records {
        let newlines = data.iter().filter(|b| **b == b'\n').count() as u64;
        let unfinished = u64::from(data.last().is_some_and(|b| *b != b'\n'));
        assert_eq!(total, newlines + unfinished);
    }
});
