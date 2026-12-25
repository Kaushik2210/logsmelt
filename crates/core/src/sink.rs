/// Name of an output field.
#[derive(Debug, Clone, Copy)]
pub enum Key<'a> {
    /// One of ours, safe to write as it is.
    Fixed(&'static str),
    /// Taken from the log line, so it may hold anything.
    FromLog(&'a str),
}

impl From<&'static str> for Key<'_> {
    fn from(name: &'static str) -> Self {
        Key::Fixed(name)
    }
}

/// Receives an event field by field. JSON and Python dicts are both written
/// through this, so the two outputs cannot drift apart.
pub trait Sink {
    type Error;

    fn begin<'k>(&mut self, key: impl Into<Key<'k>>) -> Result<(), Self::Error>;
    fn end(&mut self) -> Result<(), Self::Error>;
    fn text<'k>(&mut self, key: impl Into<Key<'k>>, value: &str) -> Result<(), Self::Error>;
    fn int<'k>(&mut self, key: impl Into<Key<'k>>, value: i64) -> Result<(), Self::Error>;
    fn flag<'k>(&mut self, key: impl Into<Key<'k>>, value: bool) -> Result<(), Self::Error>;
    fn list<'k, 'v>(
        &mut self,
        key: impl Into<Key<'k>>,
        values: &mut dyn Iterator<Item = &'v str>,
    ) -> Result<(), Self::Error>;
}
