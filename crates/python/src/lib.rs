//! Python bindings. All parsing lives in `logsmelt-core`; this only converts.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod arrow;
mod batch;
mod dict;
mod options;
mod single;

use pyo3::prelude::*;

/// Why one line, or the rest of a file, could not be parsed.
#[pyclass(frozen, get_all, name = "ParseError", module = "logsmelt")]
pub struct PyParseError {
    line_number: Option<u64>,
    reason: &'static str,
    message: &'static str,
    raw: Py<pyo3::types::PyBytes>,
}

impl PyParseError {
    fn new(py: Python<'_>, line_number: Option<u64>, reason: logsmelt_core::Reason, raw: &[u8]) -> Self {
        Self {
            line_number,
            reason: reason.code(),
            message: reason.message(),
            raw: pyo3::types::PyBytes::new(py, raw).unbind(),
        }
    }
}

#[pymethods]
impl PyParseError {
    fn __repr__(&self) -> String {
        let line = self.line_number.map_or_else(|| "None".to_owned(), |n| n.to_string());
        format!("ParseError(line_number={line}, reason='{}')", self.reason)
    }
}

#[pymodule]
mod _logsmelt {
    use pyo3::prelude::*;
    use pyo3::types::PyTuple;

    #[pymodule_export]
    use super::PyParseError;
    #[pymodule_export]
    use super::arrow::ArrowEvents;
    #[pymodule_export]
    use super::batch::{Batch, BatchIterator, parse_file};
    #[pymodule_export]
    use super::options::PyLimits;
    #[pymodule_export]
    use super::single::{PyEvent, parse};

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        module.add("__version__", env!("CARGO_PKG_VERSION"))?;
        module.add("OCSF_VERSION", logsmelt_core::OCSF_VERSION)?;
        module.add("FORMATS", PyTuple::new(module.py(), logsmelt_core::Format::ALL.map(|f| f.name()))?)
    }
}
