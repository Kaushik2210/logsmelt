//! Reads JSON (RFC 8259) without recursion and without copying.
//!
//! `read` checks a whole text once. After that a value is just the piece of text
//! that holds it, and its parts are found again when they are asked for. Numbers
//! are never rounded, and a name that occurs twice in one object is an error,
//! because parsers disagree on which value counts.
use crate::Reason;
use crate::event::has_control;
use memchr::memchr2;
use std::borrow::Cow;

/// One valid JSON value, exactly as written.
#[derive(Debug, Clone, Copy)]
pub struct Value<'a>(&'a str);

pub struct Checked<'a> {
    pub value: Value<'a>,
    /// A string holds half of a surrogate pair, so it does not stand for text.
    pub undecodable: bool,
    /// A string holds control characters other than tabs and line endings.
    pub control: bool,
}

/// A piece of a value, for writing it elsewhere.
#[derive(Debug, Clone, PartialEq)]
pub enum Token<'a> {
    Object,
    EndObject,
    List,
    EndList,
    Key(Cow<'a, str>),
    Text(Cow<'a, str>),
    Number(Number<'a>),
    Flag(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Number<'a> {
    Int(i64),
    /// Too large for 64 bits, or minus zero.
    BigInt(&'a str),
    Float(f64, &'a str),
    /// More than other JSON readers can hold, so it is passed on as text.
    Unusual(&'a str),
}

impl<'a> Number<'a> {
    fn read(text: &'a str) -> Self {
        if text.len() > 40 {
            return Number::Unusual(text);
        }
        if let Some(number) = text.parse().ok().filter(|_| text != "-0") {
            return Number::Int(number);
        }
        if !text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
            return Number::BigInt(text);
        }
        text.parse().ok().filter(|n: &f64| n.is_finite()).map_or(Number::Unusual(text), |n| Number::Float(n, text))
    }
}

/// Checks that `text` is one JSON value and nothing else. `max_fields` counts the
/// names in all objects together.
pub fn read(text: &str, max_depth: usize, max_fields: usize) -> Result<Checked<'_>, Reason> {
    let mut scan = Scanner { text, at: 0 };
    let mut check = Check { undecodable: false, control: false, fields: 0, max_fields, names: Vec::new() };
    // For every open object, how many names were known before it. None for lists.
    let mut open: Vec<Option<usize>> = Vec::new();
    scan.skip_space();
    let start = scan.at;
    'value: loop {
        scan.skip_space();
        match scan.peek().ok_or(Reason::MalformedJson)? {
            bracket @ (b'{' | b'[') => {
                if open.len() >= max_depth {
                    return Err(Reason::TooDeep);
                }
                scan.step(1);
                scan.skip_space();
                open.push((bracket == b'{').then_some(check.names.len()));
                let empty = scan.peek() == Some(if bracket == b'{' { b'}' } else { b']' });
                if !empty && bracket == b'{' {
                    check.name(&mut scan)?;
                }
                if !empty {
                    continue 'value;
                }
            }
            b'"' => check.string(scan.string().ok_or(Reason::MalformedJson)?)?,
            _ => {
                let word = scan.word();
                if !matches!(word, "true" | "false" | "null") && !is_json_number(word) {
                    return Err(Reason::MalformedJson);
                }
            }
        }
        // A value is complete. Close what it completes, up to the next value.
        loop {
            scan.skip_space();
            let Some(names) = open.last().copied() else {
                let value = Value(text.get(start..scan.at).unwrap_or_default().trim_end_matches(is_space));
                let (undecodable, control) = (check.undecodable, check.control);
                return if scan.peek().is_none() {
                    Ok(Checked { value, undecodable, control })
                } else {
                    Err(Reason::MalformedJson)
                };
            };
            match (scan.peek(), names) {
                (Some(b','), Some(_)) => {
                    scan.step(1);
                    scan.skip_space();
                    check.name(&mut scan)?;
                    continue 'value;
                }
                (Some(b','), None) => {
                    scan.step(1);
                    continue 'value;
                }
                (Some(b'}'), Some(known)) => check.finish_object(known)?,
                (Some(b']'), None) => {}
                _ => return Err(Reason::MalformedJson),
            }
            scan.step(1);
            open.pop();
        }
    }
}

struct Check<'a> {
    undecodable: bool,
    control: bool,
    fields: usize,
    max_fields: usize,
    /// Of all open objects.
    names: Vec<Cow<'a, str>>,
}

impl<'a> Check<'a> {
    /// Reads `"name" :`
    fn name(&mut self, scan: &mut Scanner<'a>) -> Result<(), Reason> {
        let name = scan.string().ok_or(Reason::MalformedJson)?;
        self.string(name)?;
        self.fields = self.fields.saturating_add(1);
        if self.fields > self.max_fields {
            return Err(Reason::TooManyFields);
        }
        self.names.push(decode(name));
        scan.skip_space();
        if scan.peek() != Some(b':') {
            return Err(Reason::MalformedJson);
        }
        scan.step(1);
        Ok(())
    }

    fn finish_object(&mut self, known: usize) -> Result<(), Reason> {
        let names = self.names.get_mut(known..).unwrap_or_default();
        names.sort_unstable();
        if names.iter().zip(names.iter().skip(1)).any(|(a, b)| a == b) {
            return Err(Reason::DuplicateNames);
        }
        self.names.truncate(known);
        Ok(())
    }

    /// RFC 8259 section 7: no raw control characters, and only these escapes.
    fn string(&mut self, raw: &str) -> Result<(), Reason> {
        if raw.bytes().any(|b| b < 0x20) {
            return Err(Reason::MalformedJson);
        }
        self.control |= has_control(raw);
        let mut rest = raw;
        while let Some((_, escape)) = rest.split_once('\\') {
            let (c, after) = unescape(escape).ok_or(Reason::MalformedJson)?;
            self.undecodable |= c.is_none();
            self.control |= c.is_some_and(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'));
            rest = after;
        }
        Ok(())
    }
}

/// Reads what follows a backslash. The character is None for half of a surrogate pair.
fn unescape(text: &str) -> Option<(Option<char>, &str)> {
    let mut chars = text.chars();
    let c = match chars.next()? {
        c @ ('"' | '\\' | '/') => c,
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'u' => {
            let (first, rest) = hex4(chars.as_str())?;
            if (0xd800..0xdc00).contains(&first)
                && let Some((second, rest)) = rest.strip_prefix("\\u").and_then(hex4)
                && (0xdc00..0xe000).contains(&second)
            {
                // RFC 8259 section 7: twelve characters for one outside the first plane.
                let high = first.wrapping_sub(0xd800) << 10;
                let low = second.wrapping_sub(0xdc00);
                return Some((char::from_u32((high | low).wrapping_add(0x1_0000)), rest));
            }
            return Some((char::from_u32(first), rest));
        }
        _ => return None,
    };
    Some((Some(c), chars.as_str()))
}

fn hex4(text: &str) -> Option<(u32, &str)> {
    let (digits, rest) = text.split_at_checked(4)?;
    // from_str_radix would accept a sign.
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((u32::from_str_radix(digits, 16).ok()?, rest))
}

/// The text of a checked string. One that does not stand for text stays as written.
fn decode(raw: &str) -> Cow<'_, str> {
    let Some((before, _)) = raw.split_once('\\') else {
        return Cow::Borrowed(raw);
    };
    let mut out = String::with_capacity(raw.len());
    let mut before = before;
    let mut rest = raw;
    while let Some(escape) = rest.get(before.len()..).and_then(|tail| tail.strip_prefix('\\')) {
        out.push_str(before);
        let Some((Some(c), after)) = unescape(escape) else {
            return Cow::Borrowed(raw);
        };
        out.push(c);
        rest = after;
        before = rest.split_once('\\').map_or(rest, |(before, _)| before);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// RFC 8259 section 6: `-` int frac exp, without leading zeros.
fn is_json_number(text: &str) -> bool {
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let text = text.strip_prefix('-').unwrap_or(text);
    let whole = digits(text);
    if whole == 0 || (whole > 1 && text.starts_with('0')) {
        return false;
    }
    let mut rest = text.get(whole..).unwrap_or_default();
    if let Some(fraction) = rest.strip_prefix('.') {
        let length = digits(fraction);
        if length == 0 {
            return false;
        }
        rest = fraction.get(length..).unwrap_or_default();
    }
    if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
        let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        return digits(exponent) > 0 && digits(exponent) == exponent.len();
    }
    rest.is_empty()
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

struct Scanner<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Scanner<'a> {
    fn rest(&self) -> &'a [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn step(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes);
    }

    fn skip_while(&mut self, accept: impl Fn(u8) -> bool) {
        let count = self.rest().iter().take_while(|b| accept(**b)).count();
        self.step(count);
    }

    fn skip_space(&mut self) {
        self.skip_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    }

    /// The raw inside of the string that starts here.
    fn string(&mut self) -> Option<&'a str> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.step(1);
        let start = self.at;
        loop {
            let found = memchr2(b'"', b'\\', self.rest())?;
            self.step(found);
            if self.peek() == Some(b'"') {
                let raw = self.text.get(start..self.at);
                self.step(1);
                return raw;
            }
            self.step(2);
        }
    }

    /// A number, `true`, `false` or `null`.
    fn word(&mut self) -> &'a str {
        let start = self.at;
        self.skip_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        self.text.get(start..self.at).unwrap_or_default()
    }

    /// Any checked value.
    fn value(&mut self) -> Value<'a> {
        let start = self.at;
        let mut depth = 0_usize;
        loop {
            match self.peek() {
                Some(b'"') => {
                    self.string();
                }
                Some(b'{' | b'[') => {
                    depth = depth.saturating_add(1);
                    self.step(1);
                }
                Some(b'}' | b']') if depth > 0 => {
                    depth = depth.saturating_sub(1);
                    self.step(1);
                }
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',' | b':') if depth > 0 => self.step(1),
                Some(b) if b.is_ascii_alphanumeric() || b == b'-' => {
                    self.word();
                }
                _ => break,
            }
            if depth == 0 {
                break;
            }
        }
        Value(self.text.get(start..self.at).unwrap_or_default())
    }

    /// Skips spaces and separators, to the next part of a checked value.
    fn next_part(&mut self) -> Option<u8> {
        self.skip_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b':'));
        self.peek()
    }
}

impl<'a> Value<'a> {
    pub fn is_null(self) -> bool {
        self.0 == "null"
    }

    pub fn text(self) -> Option<Cow<'a, str>> {
        self.raw_text().map(decode)
    }

    /// A string without escapes.
    pub fn plain_text(self) -> Option<&'a str> {
        self.raw_text().filter(|text| !text.contains('\\'))
    }

    fn raw_text(self) -> Option<&'a str> {
        self.0.strip_prefix('"')?.strip_suffix('"')
    }

    pub fn flag(self) -> Option<bool> {
        match self.0 {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    /// The names and values of an object.
    pub fn members(self) -> Option<impl Iterator<Item = (Cow<'a, str>, Value<'a>)>> {
        let mut scan = Scanner { text: self.0.strip_prefix('{')?, at: 0 };
        Some(std::iter::from_fn(move || {
            scan.next_part();
            let name = scan.string()?;
            scan.next_part();
            Some((decode(name), scan.value()))
        }))
    }

    /// The values in a list.
    pub fn items(self) -> Option<impl Iterator<Item = Value<'a>>> {
        let mut scan = Scanner { text: self.0.strip_prefix('[')?, at: 0 };
        Some(std::iter::from_fn(move || (scan.next_part()? != b']').then(|| scan.value())))
    }

    pub fn tokens(self) -> impl Iterator<Item = Token<'a>> {
        let mut scan = Scanner { text: self.0, at: 0 };
        std::iter::from_fn(move || {
            Some(match scan.next_part()? {
                b'"' => {
                    let text = decode(scan.string()?);
                    scan.skip_space();
                    // In a valid text only names are followed by a colon.
                    if scan.peek() == Some(b':') { Token::Key(text) } else { Token::Text(text) }
                }
                bracket @ (b'{' | b'[' | b'}' | b']') => {
                    scan.step(1);
                    match bracket {
                        b'{' => Token::Object,
                        b'}' => Token::EndObject,
                        b'[' => Token::List,
                        _ => Token::EndList,
                    }
                }
                _ => match scan.word() {
                    "" => return None,
                    "true" => Token::Flag(true),
                    "false" => Token::Flag(false),
                    "null" => Token::Null,
                    number => Token::Number(Number::read(number)),
                },
            })
        })
    }
}
