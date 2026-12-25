use crate::PyParseError;
use crate::dict::event_dict;
use crate::options::{PyLimits, epoch_ms, options};
use logsmelt_core::{Line, Options, Outcome, Reason, detect, parse_line};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};
use std::time::SystemTime;

/// The result of parsing one line.
#[pyclass(frozen, name = "Event", module = "logsmelt")]
pub struct PyEvent {
    raw: Vec<u8>,
    options: Options,
    /// The format the line was read as, or "unknown".
    #[pyo3(get)]
    format: &'static str,
    /// Why the line could not be parsed, or None.
    #[pyo3(get)]
    error: Option<Py<PyParseError>>,
}

#[pymethods]
impl PyEvent {
    /// True if the line was parsed.
    #[getter]
    fn ok(&self) -> bool {
        self.error.is_none()
    }

    /// The OCSF event, or None if the line could not be parsed.
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        if self.error.is_some() {
            return Ok(None);
        }
        match parse_line(&Line::new(&self.raw), &self.options) {
            Outcome::Event(event) => event_dict(py, &event).map(Some),
            Outcome::Error(_) => Ok(None),
        }
    }

    /// The OCSF event as compact JSON, or None if the line could not be parsed.
    fn to_json(&self) -> Option<String> {
        if self.error.is_some() {
            return None;
        }
        match parse_line(&Line::new(&self.raw), &self.options) {
            Outcome::Event(event) => {
                let mut out = Vec::new();
                event.write_json(&mut out);
                String::from_utf8(out).ok()
            }
            Outcome::Error(_) => None,
        }
    }

    fn __repr__(&self) -> String {
        format!("Event(ok={}, format='{}')", if self.ok() { "True" } else { "False" }, self.format)
    }
}

/// Parse one log line. Never raises because of what the line contains.
#[pyfunction]
#[pyo3(signature = (line, format="auto", *, year=None, tz=None, limits=None))]
pub fn parse(
    py: Python<'_>,
    line: &Bound<'_, PyAny>,
    format: &str,
    year: Option<i16>,
    tz: Option<&str>,
    limits: Option<&PyLimits>,
) -> PyResult<PyEvent> {
    let limits = limits.map(|limits| limits.0.clone()).unwrap_or_default();
    let options = options(format, year, tz, limits.max_fields, epoch_ms(SystemTime::now()))?;
    let max = limits.max_line_bytes;
    let mut raw = bytes(line)?;
    let reason = if Line::new(&raw).raw().len() > max {
        raw.truncate(max);
        Some(Reason::LineTooLong)
    } else {
        match parse_line(&Line::new(&raw), &options) {
            Outcome::Event(_) => None,
            Outcome::Error(error) => Some(error.reason),
        }
    };
    let format = match options.format {
        Some(format) => format.name(),
        None => detect(&Line::new(&raw)).filter(|_| reason.is_none()).map_or("unknown", |f| f.name()),
    };
    let error =
        reason.map(|reason| Py::new(py, PyParseError::new(py, None, reason, Line::new(&raw).raw()))).transpose()?;
    Ok(PyEvent { raw, options, format, error })
}

fn bytes(line: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = line.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    let Ok(text) = line.cast::<PyString>() else {
        return Err(PyTypeError::new_err("line must be str or bytes"));
    };
    if let Ok(text) = text.to_cow() {
        return Ok(text.into_owned().into_bytes());
    }
    // Lone surrogates: undo errors="surrogateescape" if that is where they came
    // from, otherwise encode them as they are. Both show up as invalid UTF-8.
    let encoded = text
        .call_method1("encode", ("utf-8", "surrogateescape"))
        .or_else(|_| text.call_method1("encode", ("utf-8", "surrogatepass")))?;
    Ok(encoded.cast::<PyBytes>()?.as_bytes().to_vec())
}
