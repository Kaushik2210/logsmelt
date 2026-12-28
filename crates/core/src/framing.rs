//! Splits a stream into lines, or into the records of a CloudTrail file.
//!
//! CloudTrail writes one JSON object per file, `{"Records":[...]}`, usually on a
//! single line of up to 50 MB. Its records are cut out here one at a time, without
//! holding the file in memory. Whether a record is valid JSON is the parser's concern:
//! this only follows quotes and brackets.
use crate::error::Reason;
use crate::reader::Limits;
use memchr::{memchr, memchr2};
use std::io::{self, BufRead, Cursor, ErrorKind, Read};

pub enum Found {
    /// A line or a record. It may be empty.
    Line {
        too_long: bool,
        terminated: bool,
    },
    End,
    Stopped(Reason),
}

const OPENING: [&[u8]; 4] = [b"{", b"\"Records\"", b":", b"["];
const CLOSING: [&[u8]; 1] = [b"}"];
/// Room for the opening of a CloudTrail file, spaces included.
const MAX_HELD: usize = 1024;

#[derive(Debug, Clone, Copy)]
enum Mode {
    /// Before a file that may be CloudTrail's.
    Start,
    Lines,
    /// Inside the list. A comma promises another record.
    Records {
        after_comma: bool,
    },
    /// Between the list and the last brace.
    Closing,
}

#[derive(Debug)]
pub struct Framing {
    mode: Mode,
    /// Bytes that were read to find out what the file is, but turned out to be text.
    held: Vec<u8>,
    /// A list of records was read to its end.
    had_records: bool,
}

impl Framing {
    pub fn new() -> Self {
        Self { mode: Mode::Start, held: Vec::new(), had_records: false }
    }

    /// Appends the next line or record to `out`.
    pub fn next(&mut self, input: &mut impl BufRead, out: &mut Vec<u8>, limits: &Limits) -> io::Result<Found> {
        loop {
            match self.mode {
                Mode::Start => {
                    if self.matches(input, out, &OPENING)? {
                        self.mode = Mode::Records { after_comma: false };
                        continue;
                    }
                    self.mode = Mode::Lines;
                    if self.had_records {
                        // Spaces after the last brace are not a blank line.
                        let spaces = self.held.iter().take_while(|b| b.is_ascii_whitespace()).count();
                        self.held.drain(..spaces);
                        if self.held.is_empty() && fill(input)?.is_empty() {
                            return Ok(Found::End);
                        }
                    }
                }
                Mode::Lines if self.held.is_empty() => return next_line(input, out, limits),
                Mode::Lines => {
                    let mut held = Cursor::new(std::mem::take(&mut self.held));
                    let found = next_line(&mut (&mut held).chain(input), out, limits);
                    held.read_to_end(&mut self.held)?;
                    return found;
                }
                Mode::Records { after_comma } => {
                    let start = out.len();
                    let record = next_record(input, out, limits.max_record_bytes)?;
                    let Some((separator, too_long)) = record else {
                        return Ok(Found::Stopped(Reason::CutShort));
                    };
                    self.mode = if separator == b',' { Mode::Records { after_comma: true } } else { Mode::Closing };
                    if out.len() > start || separator == b',' || after_comma {
                        return Ok(Found::Line { too_long, terminated: true });
                    }
                }
                Mode::Closing => {
                    if self.matches(input, out, &CLOSING)? {
                        self.mode = Mode::Start;
                        self.had_records = true;
                    } else if fill(input)?.is_empty() {
                        return Ok(Found::Stopped(Reason::CutShort));
                    } else {
                        // Not what CloudTrail writes. Nothing may get lost, so the rest is text.
                        self.mode = Mode::Lines;
                    }
                }
            }
        }
    }

    /// Reads `parts`, with any spaces before each. If something else comes first, the
    /// bytes read so far are in `held`.
    fn matches(&mut self, input: &mut impl BufRead, out: &mut Vec<u8>, parts: &[&[u8]]) -> io::Result<bool> {
        self.held.clear();
        for part in parts {
            let mut wanted = part.iter();
            while let Some(expected) = wanted.as_slice().first() {
                let next = match fill(input) {
                    Ok(available) => available.first().copied(),
                    Err(error) => {
                        out.append(&mut self.held);
                        return Err(error);
                    }
                };
                let Some(byte) = next.filter(|_| self.held.len() < MAX_HELD) else { return Ok(false) };
                if byte == *expected {
                    wanted.next();
                } else if wanted.len() < part.len() || !byte.is_ascii_whitespace() {
                    return Ok(false);
                }
                self.held.push(byte);
                input.consume(1);
            }
        }
        self.held.clear();
        Ok(true)
    }
}

/// What is buffered, or more if nothing is. Empty at the end.
fn fill(input: &mut impl BufRead) -> io::Result<&[u8]> {
    // Returning the borrow from inside the loop needs a second call, which is free.
    loop {
        match input.fill_buf() {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
            Ok(_) => break,
        }
    }
    input.fill_buf()
}

/// Appends one line to `out` without its newline. Bytes past the limit are dropped as
/// they are read, so a huge line costs no memory.
fn next_line(input: &mut impl BufRead, out: &mut Vec<u8>, limits: &Limits) -> io::Result<Found> {
    let mut length = 0_usize;
    let mut max = 0;
    let mut seen = false;
    let mut too_long = false;
    loop {
        let available = fill(input)?;
        if available.is_empty() {
            return Ok(if seen { Found::Line { too_long, terminated: false } } else { Found::End });
        }
        if !seen {
            max = limits.max_bytes(available);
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

/// Appends one record to `out`, without the spaces around it, and returns the comma or
/// bracket after it. None if the data ends first.
fn next_record(input: &mut impl BufRead, out: &mut Vec<u8>, max: usize) -> io::Result<Option<(u8, bool)>> {
    let start = out.len();
    let mut brackets = Brackets::default();
    let mut started = false;
    let mut too_long = false;
    loop {
        let available = fill(input)?;
        if available.is_empty() {
            return Ok(None);
        }
        let spaces = if started { 0 } else { available.iter().take_while(|b| b.is_ascii_whitespace()).count() };
        let text = available.get(spaces..).unwrap_or_default();
        started = !text.is_empty();
        let (length, separator) = brackets.record_end(text);
        let part = text.get(..length).unwrap_or(text);
        let room = max.saturating_sub(out.len().saturating_sub(start));
        let kept = part.get(..room).unwrap_or(part);
        out.extend_from_slice(kept);
        too_long |= kept.len() < part.len();
        let used = spaces.saturating_add(part.len()).saturating_add(usize::from(separator.is_some()));
        input.consume(used);
        if let Some(separator) = separator {
            if !too_long {
                while out.len() > start && out.last().is_some_and(u8::is_ascii_whitespace) {
                    out.pop();
                }
            }
            return Ok(Some((separator, too_long)));
        }
    }
}

/// Where in a record the data so far ended.
#[derive(Debug, Default)]
struct Brackets {
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl Brackets {
    /// The length of the record in `text` and the separator that ends it, if it is there.
    fn record_end(&mut self, text: &[u8]) -> (usize, Option<u8>) {
        let mut at = 0_usize;
        loop {
            let rest = text.get(at..).unwrap_or_default();
            let found = if self.escaped {
                (!rest.is_empty()).then_some(0)
            } else if self.in_string {
                memchr2(b'"', b'\\', rest)
            } else {
                rest.iter().position(|b| matches!(b, b'"' | b'{' | b'[' | b'}' | b']' | b','))
            };
            let Some((found, byte)) = found.and_then(|found| Some((found, *rest.get(found)?))) else {
                return (text.len(), None);
            };
            at = at.saturating_add(found);
            if self.escaped {
                self.escaped = false;
            } else if self.in_string {
                self.in_string = byte != b'"';
                self.escaped = byte == b'\\';
            } else {
                match byte {
                    b',' | b']' if self.depth == 0 => return (at, Some(byte)),
                    b'"' => self.in_string = true,
                    b'{' | b'[' => self.depth = self.depth.saturating_add(1),
                    b'}' | b']' => self.depth = self.depth.saturating_sub(1),
                    _ => {}
                }
            }
            at = at.saturating_add(1);
        }
    }
}
