/// Why a line, or the rest of a file, could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    EmptyLine,
    EmbeddedNewline,
    UnknownFormat,
    MissingHeader,
    MissingFields,
    BadTimestamp,
    UnsupportedVersion,
    TooManyFields,
    LineTooLong,
    DecompressedTooLarge,
    CorruptGzip,
}

impl Reason {
    /// Stable identifier for programs.
    pub fn code(self) -> &'static str {
        match self {
            Reason::EmptyLine => "empty_line",
            Reason::EmbeddedNewline => "embedded_newline",
            Reason::UnknownFormat => "unknown_format",
            Reason::MissingHeader => "missing_header",
            Reason::MissingFields => "missing_fields",
            Reason::BadTimestamp => "bad_timestamp",
            Reason::UnsupportedVersion => "unsupported_version",
            Reason::TooManyFields => "too_many_fields",
            Reason::LineTooLong => "line_too_long",
            Reason::DecompressedTooLarge => "decompressed_too_large",
            Reason::CorruptGzip => "corrupt_gzip",
        }
    }

    /// Explanation for people. Never contains log content.
    pub fn message(self) -> &'static str {
        match self {
            Reason::EmptyLine => "the line is empty",
            Reason::EmbeddedNewline => "the text holds more than one line; use parse_file for files",
            Reason::UnknownFormat => "no supported format clearly matches this line; name the format if you know it",
            Reason::MissingHeader => "the line does not start with the header that this format requires",
            Reason::MissingFields => "the line does not have the fields that this format requires",
            Reason::BadTimestamp => "the timestamp is not a real date and time",
            Reason::UnsupportedVersion => "only version 1 of the RFC 5424 format is known",
            Reason::TooManyFields => "the line has more fields than max_fields allows",
            Reason::LineTooLong => "the line is longer than max_line_bytes; raw holds only its start",
            Reason::DecompressedTooLarge => {
                "decompressed data went over max_decompressed_bytes; the rest of the file was not read"
            }
            Reason::CorruptGzip => "the gzip data is damaged or cut short; the rest of the file was not read",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    pub reason: Reason,
}

impl ParseError {
    pub fn new(reason: Reason) -> Self {
        Self { reason }
    }
}
