use crate::sink::{Key, Sink};
use crate::value::{Number, Token, Value};
use std::convert::Infallible;

/// Writes one compact JSON object. Output never contains a raw control character,
/// so a log line cannot break JSON lines or smuggle terminal escapes.
pub struct JsonSink<'o> {
    out: &'o mut Vec<u8>,
    first: bool,
}

impl<'o> JsonSink<'o> {
    pub fn new(out: &'o mut Vec<u8>) -> Self {
        out.push(b'{');
        Self { out, first: true }
    }

    pub fn finish(self) {
        self.out.push(b'}');
    }

    fn key<'k>(&mut self, key: impl Into<Key<'k>>) {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
        match key.into() {
            Key::Fixed(name) => {
                self.out.push(b'"');
                self.out.extend_from_slice(name.as_bytes());
                self.out.push(b'"');
            }
            Key::FromLog(name) => write_string(self.out, name),
        }
        self.out.push(b':');
    }
}

impl Sink for JsonSink<'_> {
    type Error = Infallible;

    fn begin<'k>(&mut self, key: impl Into<Key<'k>>) -> Result<(), Infallible> {
        self.key(key);
        self.out.push(b'{');
        self.first = true;
        Ok(())
    }

    fn end(&mut self) -> Result<(), Infallible> {
        self.out.push(b'}');
        self.first = false;
        Ok(())
    }

    fn text<'k>(&mut self, key: impl Into<Key<'k>>, value: &str) -> Result<(), Infallible> {
        self.key(key);
        write_string(self.out, value);
        Ok(())
    }

    fn int<'k>(&mut self, key: impl Into<Key<'k>>, value: i64) -> Result<(), Infallible> {
        self.key(key);
        write_int(self.out, value);
        Ok(())
    }

    fn flag<'k>(&mut self, key: impl Into<Key<'k>>, value: bool) -> Result<(), Infallible> {
        self.key(key);
        self.out.extend_from_slice(if value { b"true" } else { b"false" });
        Ok(())
    }

    fn list<'k, 'v>(
        &mut self,
        key: impl Into<Key<'k>>,
        values: &mut dyn Iterator<Item = &'v str>,
    ) -> Result<(), Infallible> {
        self.key(key);
        self.out.push(b'[');
        for (index, value) in values.enumerate() {
            if index > 0 {
                self.out.push(b',');
            }
            write_string(self.out, value);
        }
        self.out.push(b']');
        Ok(())
    }

    fn json<'k>(&mut self, key: impl Into<Key<'k>>, value: Value<'_>) -> Result<(), Infallible> {
        self.key(key);
        write_value(self.out, value);
        Ok(())
    }

    fn begin_list<'k>(&mut self, key: impl Into<Key<'k>>) -> Result<(), Infallible> {
        self.key(key);
        self.out.push(b'[');
        self.first = true;
        Ok(())
    }

    fn item(&mut self) -> Result<(), Infallible> {
        if !self.first {
            self.out.push(b',');
        }
        self.out.push(b'{');
        self.first = true;
        Ok(())
    }

    fn end_list(&mut self) -> Result<(), Infallible> {
        self.out.push(b']');
        self.first = false;
        Ok(())
    }
}

/// Without the spaces between its parts, and escaped like everything else.
pub fn write_value(out: &mut Vec<u8>, value: Value<'_>) {
    let mut first = true;
    for token in value.tokens() {
        if !first && !matches!(token, Token::EndObject | Token::EndList) {
            out.push(b',');
        }
        first = matches!(token, Token::Object | Token::List | Token::Key(_));
        match token {
            Token::Object => out.push(b'{'),
            Token::EndObject => out.push(b'}'),
            Token::List => out.push(b'['),
            Token::EndList => out.push(b']'),
            Token::Key(name) => {
                write_string(out, &name);
                out.push(b':');
            }
            Token::Text(text) => write_string(out, &text),
            Token::Number(Number::Unusual(text)) => write_string(out, text),
            Token::Number(Number::Int(number)) => write_int(out, number),
            Token::Number(Number::BigInt(text) | Number::Float(_, text)) => out.extend_from_slice(text.as_bytes()),
            Token::Flag(flag) => out.extend_from_slice(if flag { b"true" } else { b"false" }),
            Token::Null => out.extend_from_slice(b"null"),
        }
    }
}

fn write_int(out: &mut Vec<u8>, value: i64) {
    let mut buffer = [0_u8; 20];
    let mut rest = value.unsigned_abs();
    let mut used = 0_usize;
    for slot in buffer.iter_mut().rev() {
        *slot = b'0'.wrapping_add(u8::try_from(rest.wrapping_rem(10)).unwrap_or(0));
        rest = rest.wrapping_div(10);
        used = used.wrapping_add(1);
        if rest == 0 {
            break;
        }
    }
    if value < 0 {
        out.push(b'-');
    }
    out.extend(buffer.iter().skip(buffer.len().saturating_sub(used)));
}

/// Bytes that need a closer look: JSON specials, ASCII controls and DEL, plus the
/// first byte of C1 controls (0xC2) and of the U+2028/U+2029 separators (0xE2).
fn is_special(byte: u8) -> bool {
    byte < 0x20 || matches!(byte, b'"' | b'\\' | 0x7f | 0xc2 | 0xe2)
}

fn write_string(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    let mut rest = value;
    while let Some(at) = rest.bytes().position(is_special) {
        // Every special byte starts a character, so both splits succeed.
        let Some((plain, tail)) = rest.split_at_checked(at) else { break };
        out.extend_from_slice(plain.as_bytes());
        let mut chars = tail.chars();
        let Some(c) = chars.next() else { break };
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes());
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
        rest = chars.as_str();
    }
    out.extend_from_slice(rest.as_bytes());
    out.push(b'"');
}
