//! Reads plain or gzip files as batches of numbered lines, in bounded memory.
use crate::error::Reason;
use crate::{Format, Line, detect, has_structure};
use flate2::bufread::MultiGzDecoder;
use memchr::memchr;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Take};
use std::ops::Range;

const CHUNK: usize = 256 * 1024;
const BATCH_LINES: usize = 8192;
const BATCH_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Longer lines are reported as errors and skipped.
    pub max_line_bytes: usize,
    /// Most data one gzip file may expand to.
    pub max_decompressed_bytes: u64,
    /// Lines with more key-value fields are reported as errors.
    pub max_fields: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_line_bytes: 64 * 1024, max_decompressed_bytes: 8 * 1024 * 1024 * 1024, max_fields: 1024 }
    }
}

#[derive(Debug, Clone)]
pub struct RawLine {
    /// Counted from 1, blank lines included.
    pub number: u64,
    pub too_long: bool,
    range: Range<usize>,
}

/// Why the rest of the file was not read, with the unfinished line.
#[derive(Debug, Clone)]
pub struct Stop {
    pub line_number: u64,
    pub reason: Reason,
    pub raw: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct RawBatch {
    data: Vec<u8>,
    pub lines: Vec<RawLine>,
    pub blank_lines: u64,
    pub stop: Option<Stop>,
}

impl RawBatch {
    pub fn bytes(&self, line: &RawLine) -> &[u8] {
        self.data.get(line.range.clone()).unwrap_or_default()
    }

    /// Format of the file these lines came from, if they make it clear: the one
    /// recognised most often, if most lines have its structure.
    pub fn detect(&self) -> Option<Format> {
        let sample = || self.lines.iter().take(1000).map(|line| Line::new(self.bytes(line)));
        let found: Vec<Format> = sample().filter_map(|line| detect(&line)).collect();
        let count = |format: &Format| found.iter().filter(|other| *other == format).count();
        // `max_by_key` takes the last of equals, and a tie goes to the more specific
        // format, which `ALL` lists first.
        let format = Format::ALL.into_iter().rev().filter(|format| found.contains(format)).max_by_key(count)?;
        let matching = sample().filter(|line| has_structure(line, format)).count();
        (matching.saturating_mul(2) > sample().count()).then_some(format)
    }
}

type Plain = BufReader<Box<dyn Read + Send>>;

enum Source {
    Plain(Plain),
    Gzip(Box<BufReader<Take<MultiGzDecoder<Plain>>>>),
}

pub struct Reader {
    source: Source,
    limits: Limits,
    line_number: u64,
    done: bool,
}

enum Found {
    Line { too_long: bool, terminated: bool },
    End,
    Stopped(Reason),
}

impl Reader {
    /// Tells gzip from plain text by the first two bytes, not the file name.
    pub fn new(input: impl Read + Send + 'static, limits: Limits) -> io::Result<Self> {
        let mut plain: Plain = BufReader::with_capacity(CHUNK, Box::new(input));
        // RFC 1952 section 2.3.1.
        let source = if plain.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
            let decoder = MultiGzDecoder::new(plain).take(limits.max_decompressed_bytes);
            Source::Gzip(Box::new(BufReader::with_capacity(CHUNK, decoder)))
        } else {
            Source::Plain(plain)
        };
        Ok(Self { source, limits, line_number: 0, done: false })
    }

    /// Returns `None` at the end. Errors are real I/O errors; problems with the
    /// file's contents are reported in [`RawBatch::stop`].
    pub fn next_batch(&mut self) -> io::Result<Option<RawBatch>> {
        let mut batch = RawBatch::default();
        while !self.done && batch.lines.len() < BATCH_LINES && batch.data.len() < BATCH_BYTES {
            let start = batch.data.len();
            let found = match &mut self.source {
                Source::Plain(input) => next_line(input, &mut batch.data, self.limits.max_line_bytes)?,
                Source::Gzip(input) => match next_gzip_line(input, &mut batch.data, self.limits.max_line_bytes) {
                    Err(error) if is_damage(&error) => Found::Stopped(Reason::CorruptGzip),
                    found => found?,
                },
            };
            let next_number = self.line_number.saturating_add(1);
            match found {
                Found::End => self.done = true,
                Found::Stopped(reason) => {
                    self.done = true;
                    let raw = batch.data.split_off(start);
                    batch.stop = Some(Stop { line_number: next_number, reason, raw });
                }
                Found::Line { too_long, .. } => {
                    self.line_number = next_number;
                    if !too_long && batch.data.get(start..).is_some_and(|line| line.ends_with(b"\r")) {
                        batch.data.pop();
                    }
                    if batch.data.len() == start {
                        batch.blank_lines = batch.blank_lines.saturating_add(1);
                    } else {
                        let range = start..batch.data.len();
                        batch.lines.push(RawLine { number: next_number, too_long, range });
                    }
                }
            }
        }
        let empty = batch.lines.is_empty() && batch.blank_lines == 0 && batch.stop.is_none();
        Ok((!empty).then_some(batch))
    }
}

/// Appends one line to `out` without its newline. Bytes past `max` are dropped as
/// they are read, so a huge line costs no memory.
fn next_line(input: &mut impl BufRead, out: &mut Vec<u8>, max: usize) -> io::Result<Found> {
    let mut length = 0_usize;
    let mut seen = false;
    let mut too_long = false;
    loop {
        let available = match input.fill_buf() {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            available => available?,
        };
        if available.is_empty() {
            return Ok(if seen { Found::Line { too_long, terminated: false } } else { Found::End });
        }
        seen = true;
        let newline = memchr(b'\n', available);
        let part = available.get(..newline.unwrap_or(available.len())).unwrap_or_default();
        let kept = part.get(..max.saturating_sub(length)).unwrap_or(part);
        out.extend_from_slice(kept);
        length = length.saturating_add(kept.len());
        too_long |= kept.len() < part.len();
        let used = part.len().saturating_add(usize::from(newline.is_some()));
        input.consume(used);
        if newline.is_some() {
            return Ok(Found::Line { too_long, terminated: true });
        }
    }
}

/// Like `next_line`, but notices when the data ended because of the size limit.
fn next_gzip_line(
    input: &mut BufReader<Take<MultiGzDecoder<Plain>>>,
    out: &mut Vec<u8>,
    max: usize,
) -> io::Result<Found> {
    let found = next_line(input, out, max)?;
    let at_end = matches!(found, Found::End | Found::Line { terminated: false, .. });
    let capped = input.get_mut();
    if at_end && capped.limit() == 0 && capped.get_mut().read(&mut [0; 1])? > 0 {
        return Ok(Found::Stopped(Reason::DecompressedTooLarge));
    }
    Ok(found)
}

/// Tells damaged gzip data apart from a failing disk.
fn is_damage(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::UnexpectedEof)
}
