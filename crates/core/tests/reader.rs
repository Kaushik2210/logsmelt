//! Turning files into numbered lines, within fixed limits.
use flate2::{Compression, write::GzEncoder};
use logsmelt_core::{Format, Limits, RawBatch, Reader, Reason};
use std::io::{Cursor, Write};

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn read_all(data: Vec<u8>, limits: Limits) -> Vec<RawBatch> {
    let mut reader = Reader::new(Cursor::new(data), limits).unwrap();
    let mut batches = Vec::new();
    while let Some(batch) = reader.next_batch().unwrap() {
        batches.push(batch);
    }
    batches
}

/// (line number, text, cut short) for every line.
fn lines(batches: &[RawBatch]) -> Vec<(u64, String, bool)> {
    batches
        .iter()
        .flat_map(|b| b.lines.iter().map(|l| (l.number, String::from_utf8(b.bytes(l).to_vec()).unwrap(), l.too_long)))
        .collect()
}

fn line(number: u64, text: &str) -> (u64, String, bool) {
    (number, text.to_owned(), false)
}

#[test]
fn lines_are_numbered_and_blank_ones_counted() {
    let batches = read_all(b"a\n\nb\r\n\r\nc".to_vec(), Limits::default());
    assert_eq!(lines(&batches), [line(1, "a"), line(3, "b"), line(5, "c")]);
    assert_eq!(batches[0].blank_lines, 2);
    assert!(read_all(Vec::new(), Limits::default()).is_empty());
}

#[test]
fn a_long_line_is_cut_and_the_next_one_still_read() {
    let mut data = vec![b'x'; 1_000_000];
    data.extend_from_slice(b"\nshort\n");
    let limits = Limits { max_line_bytes: 10, ..Limits::default() };
    let batches = read_all(data, limits);
    assert_eq!(lines(&batches), [(1, "x".repeat(10), true), line(2, "short")]);
    // Exactly at the limit is fine.
    let limits = Limits { max_line_bytes: 5, ..Limits::default() };
    assert_eq!(lines(&read_all(b"short\n".to_vec(), limits)), [line(1, "short")]);
}

#[test]
fn gzip_is_recognised_by_content_and_may_have_several_members() {
    let mut data = gzip(b"a\nb\n");
    data.extend(gzip(b"c\n"));
    let batches = read_all(data, Limits::default());
    assert_eq!(lines(&batches), [line(1, "a"), line(2, "b"), line(3, "c")]);
}

#[test]
fn a_gzip_bomb_stops_at_the_limit() {
    let data = gzip(&b"0123456789\n".repeat(1_000_000));
    let limits = Limits { max_decompressed_bytes: 25, ..Limits::default() };
    let batches = read_all(data, limits);
    assert_eq!(lines(&batches), [line(1, "0123456789"), line(2, "0123456789")]);
    let stop = batches.last().unwrap().stop.as_ref().unwrap();
    assert_eq!((stop.reason, stop.line_number, stop.raw.as_slice()), (Reason::DecompressedTooLarge, 3, &b"012"[..]));
}

#[test]
fn the_size_limit_allows_exactly_that_much() {
    let limits = Limits { max_decompressed_bytes: 4, ..Limits::default() };
    let batches = read_all(gzip(b"a\nb\n"), limits.clone());
    assert_eq!(lines(&batches).len(), 2);
    assert!(batches[0].stop.is_none());
    // It is a limit on decompression, so plain files are not affected.
    assert_eq!(lines(&read_all(b"a\nb\nc\n".to_vec(), limits)).len(), 3);
}

#[test]
fn damaged_gzip_keeps_what_was_readable() {
    let text: String = (0..20_000).map(|i| format!("line {i}\n")).collect();
    let mut data = gzip(text.as_bytes());
    data.truncate(data.len() / 2);
    let batches = read_all(data, Limits::default());
    let read = lines(&batches);
    assert!(read.len() > 1000);
    assert_eq!(read[999], line(1000, "line 999"));
    let stop = batches.last().unwrap().stop.as_ref().unwrap();
    assert_eq!((stop.reason, stop.line_number), (Reason::CorruptGzip, read.len() as u64 + 1));
}

#[test]
fn batches_stay_small_whatever_the_file() {
    let batches = read_all(b"x\n".repeat(50_000), Limits::default());
    assert!(batches.len() > 1);
    assert!(batches.iter().all(|b| b.lines.len() <= 8192));
    assert_eq!(batches.iter().map(|b| b.lines.len()).sum::<usize>(), 50_000);
    let mut long = vec![b'y'; 60_000];
    long.push(b'\n');
    let batches = read_all(long.repeat(200), Limits::default());
    assert!(
        batches.iter().all(|b| b.lines.iter().map(|l| b.bytes(l).len()).sum::<usize>() <= 4 * 1024 * 1024 + 65_536)
    );
}

fn detected(text: &str) -> Option<Format> {
    read_all(text.as_bytes().to_vec(), Limits::default())[0].detect()
}

const LOGIND: &str = "Dec 25 10:00:00 web1 systemd-logind[1]: New session 4 of user al.\n";
const SSHD: &str = "Dec 25 10:00:00 web1 sshd[7]: Connection closed by 203.0.113.9 port 4711\n";
const KERNEL: &str = "Dec 25 10:00:00 web1 kernel: usb 1-1: new device\n";
const ACCESS: &str = "203.0.113.9 - - [25/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 5\n";
const NEW: &str = "<34>1 2026-12-25T10:00:00Z web1 app - - - x\n";

#[test]
fn a_file_gets_the_format_most_of_its_lines_show() {
    // auth.log often starts with a line that any syslog file could hold.
    assert_eq!(detected(&format!("{LOGIND}{SSHD}{SSHD}")), Some(Format::AuthLog));
    assert_eq!(detected(&format!("{SSHD}{KERNEL}{KERNEL}")), Some(Format::Syslog3164));
    assert_eq!(detected(&format!("{KERNEL}{NEW}{NEW}")), Some(Format::Syslog5424));
    assert_eq!(detected(&format!("{SSHD}{KERNEL}")), Some(Format::AuthLog));
    assert_eq!(detected(&format!("{ACCESS}{ACCESS}hello\n")), Some(Format::Combined));
}

#[test]
fn a_file_without_a_clear_majority_has_no_single_format() {
    assert_eq!(detected(&format!("{NEW}{KERNEL}")), None);
    assert_eq!(detected(&format!("{ACCESS}{KERNEL}")), None);
    assert_eq!(detected(&format!("{NEW}hello\nworld\n")), None);
}
