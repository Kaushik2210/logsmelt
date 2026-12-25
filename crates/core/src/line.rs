use std::borrow::Cow;

/// One log line without its line ending.
#[derive(Debug)]
pub struct Line<'a> {
    raw: &'a [u8],
    text: Cow<'a, str>,
}

impl<'a> Line<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        let raw = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        Self { raw, text: String::from_utf8_lossy(raw) }
    }

    pub fn raw(&self) -> &[u8] {
        self.raw
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The exact bytes, when the text had to be changed to become valid UTF-8.
    pub fn invalid_bytes(&self) -> Option<&[u8]> {
        matches!(self.text, Cow::Owned(_)).then_some(self.raw)
    }
}
