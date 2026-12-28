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
fn a_modern_syslog_file_is_recognised_by_its_system_programs() {
    let line = |program: &str| format!("2026-12-25T10:00:00.123456+00:00 web1 {program}: something\n");
    let other = line("server[7]").repeat(20);
    assert_eq!(detected(&other), None);
    assert_eq!(detected(&format!("{other}{}", line("kernel"))), Some(Format::Syslog3164));
    // One such line in the log of an application is not enough.
    for text in ["started", "INFO server: started", "started the server"] {
        let app = format!("2026-12-25T10:00:00.123456+00:00 {text}\n").repeat(20);
        assert_eq!(detected(&format!("{app}{}", line("kernel"))), None, "{text}");
    }
}

#[test]
fn a_file_without_a_clear_majority_has_no_single_format() {
    assert_eq!(detected(&format!("{NEW}{KERNEL}")), None);
    assert_eq!(detected(&format!("{ACCESS}{KERNEL}")), None);
    assert_eq!(detected(&format!("{NEW}hello\nworld\n")), None);
}

/// Records of a CloudTrail file, https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html
fn records(data: &str) -> Vec<(u64, String, bool)> {
    lines(&read_all(data.as_bytes().to_vec(), Limits::default()))
}

#[test]
fn a_cloudtrail_file_is_read_record_by_record() {
    let expected = [line(1, r#"{"a":"},{\"]"}"#), line(2, r#"{"b":[{},[1,2]]}"#)];
    assert_eq!(records(r#"{"Records":[{"a":"},{\"]"},{"b":[{},[1,2]]}]}"#), expected);
    assert_eq!(records(" {\n \"Records\" : [\r\n {\"a\":\"},{\\\"]\"} ,\n{\"b\":[{},[1,2]]}\n ]\n}\n"), expected);
    // A record may take several lines, which stay as they are.
    assert_eq!(records("{\"Records\":[{\n  \"a\": 1\n}]}"), [line(1, "{\n  \"a\": 1\n}")]);
    assert_eq!(records(r#"{"Records":[]}"#), []);
    // Several files after each other, as zcat leaves them.
    let twice = "{\"Records\":[1,2]}\n{\"Records\":[3]}{\"Records\":[4]}";
    assert_eq!(records(twice), [line(1, "1"), line(2, "2"), line(3, "3"), line(4, "4")]);
}

#[test]
fn records_do_not_depend_on_how_the_data_arrives() {
    struct Drip(Vec<u8>);
    impl std::io::Read for Drip {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() || buffer.is_empty() {
                return Ok(0);
            }
            buffer[0] = self.0.remove(0);
            Ok(1)
        }
    }
    let data = "{ \"Records\": [{\"a\":\"\\\\\"}, {\"b\":\"\\\"]}\"} ]} \n rest\n";
    let mut reader = Reader::new(Drip(data.as_bytes().to_vec()), Limits::default()).unwrap();
    let batch = reader.next_batch().unwrap().unwrap();
    assert_eq!(lines(&[batch]), records(data));
    assert_eq!(records(data).len(), 3);
}

#[test]
fn json_lines_and_other_json_stay_lines() {
    let text = "{\"eventVersion\":\"1.11\"}\n{\"Records\":1}\n{\"Records\"";
    assert_eq!(
        records(text),
        [line(1, "{\"eventVersion\":\"1.11\"}"), line(2, "{\"Records\":1}"), line(3, "{\"Records\"")]
    );
    assert_eq!(records("{\n\n\"Recorded\":[]}"), [line(1, "{"), line(3, "\"Recorded\":[]}")]);
    // What follows the list is not lost.
    assert_eq!(records("{\"Records\":[1],\"x\":2}\ny"), [line(1, "1"), line(2, ",\"x\":2}"), line(3, "y")]);
    assert_eq!(records("{\"Records\":[1]}\n\n y\nz"), [line(1, "1"), line(2, "y"), line(3, "z")]);
    let spaces = format!("{{{}\"Records\":[1]}}", " ".repeat(5000));
    assert_eq!(records(&spaces), [line(1, &spaces)]);
}

#[test]
fn gaps_in_the_list_are_counted_and_junk_is_kept() {
    let batches = read_all(br#"{"Records":[,1,,"a,]" x,}]}"#.to_vec(), Limits::default());
    assert_eq!(lines(&batches), [line(2, "1"), line(4, r#""a,]" x"#), line(5, "}")]);
    assert_eq!(batches[0].blank_lines, 2);
    assert_eq!(read_all(br#"{"Records":[1,]}"#.to_vec(), Limits::default())[0].blank_lines, 1);
}

#[test]
fn a_cloudtrail_file_that_ends_early_says_so() {
    for (data, count, raw) in [
        (r#"{"Records":[1,{"a":"#, 1, r#"{"a":"#),
        (r#"{"Records":[1,"#, 1, ""),
        (r#"{"Records":[1"#, 0, "1"),
        (r#"{"Records":["#, 0, ""),
        (r#"{"Records":[1]"#, 1, ""),
        (r#"{"Records":[{"a":"\"#, 0, r#"{"a":"\"#),
    ] {
        let batches = read_all(data.as_bytes().to_vec(), Limits::default());
        let batch = batches.last().unwrap();
        assert_eq!(batch.lines.len(), count, "{data}");
        let stop = batch.stop.as_ref().unwrap();
        assert_eq!(
            (stop.reason, stop.line_number, stop.raw.as_slice()),
            (Reason::CutShort, count as u64 + 1, raw.as_bytes())
        );
    }
}

#[test]
fn a_long_record_is_cut_and_the_next_one_still_read() {
    let limits = Limits { max_record_bytes: 10, max_line_bytes: 5, ..Limits::default() };
    let data = format!(r#"{{"Records":[{{"a":"{}]}},"}},{{"b":1}}]}}"#, "x".repeat(1_000_000));
    assert_eq!(
        lines(&read_all(data.into_bytes(), limits.clone())),
        [(1, r#"{"a":"xxxx"#.into(), true), line(2, r#"{"b":1}"#)]
    );
    // JSON lines have the same limit, other lines their own.
    let batches = read_all(b"{12345678}\n{123456789}\n12345\n123456".to_vec(), limits);
    assert_eq!(
        lines(&batches),
        [line(1, "{12345678}"), (2, "{123456789".into(), true), line(3, "12345"), (4, "12345".into(), true)]
    );
}

#[test]
fn compressed_records_obey_the_total_limit() {
    let data = gzip(format!(r#"{{"Records":[{}{{}}]}}"#, "{},".repeat(999)).as_bytes());
    assert_eq!(lines(&read_all(data.clone(), Limits::default())).len(), 1000);
    let batches = read_all(data, Limits { max_decompressed_bytes: 12 + 9, ..Limits::default() });
    assert_eq!(lines(&batches).len(), 3);
    assert_eq!(batches.last().unwrap().stop.as_ref().unwrap().reason, Reason::DecompressedTooLarge);
}

#[test]
fn a_large_cloudtrail_file_stays_in_bounded_batches() {
    let record = format!(r#"{{"a":"{}"}}"#, "x".repeat(2000));
    let data = format!(r#"{{"Records":[{}{record}]}}"#, format!("{record},").repeat(20_000));
    let batches = read_all(data.into_bytes(), Limits::default());
    assert!(batches.len() > 5);
    assert_eq!(lines(&batches).last().unwrap().0, 20_001);
}
