/// Receives an event field by field. JSON and Python dicts are both written
/// through this, so the two outputs cannot drift apart.
pub trait Sink {
    type Error;

    fn begin(&mut self, key: &'static str) -> Result<(), Self::Error>;
    fn end(&mut self) -> Result<(), Self::Error>;
    fn text(&mut self, key: &'static str, value: &str) -> Result<(), Self::Error>;
    fn int(&mut self, key: &'static str, value: i64) -> Result<(), Self::Error>;
    fn flag(&mut self, key: &'static str, value: bool) -> Result<(), Self::Error>;
    fn list(&mut self, key: &'static str, values: &mut dyn Iterator<Item = &'static str>) -> Result<(), Self::Error>;
}
