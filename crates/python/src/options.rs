use logsmelt_core::{Format, Limits, Options, Zone};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// Bounds on what one line or file may cost.
#[pyclass(frozen, eq, name = "Limits", module = "logsmelt", from_py_object)]
#[derive(Clone, PartialEq)]
pub struct PyLimits(pub Limits);

#[pymethods]
impl PyLimits {
    #[new]
    #[pyo3(signature = (*, max_line_bytes=None, max_record_bytes=None, max_decompressed_bytes=None, max_fields=None, max_depth=None))]
    fn new(
        max_line_bytes: Option<usize>,
        max_record_bytes: Option<usize>,
        max_decompressed_bytes: Option<u64>,
        max_fields: Option<usize>,
        max_depth: Option<usize>,
    ) -> Self {
        let default = Limits::default();
        Self(Limits {
            max_line_bytes: max_line_bytes.unwrap_or(default.max_line_bytes),
            max_record_bytes: max_record_bytes.unwrap_or(default.max_record_bytes),
            max_decompressed_bytes: max_decompressed_bytes.unwrap_or(default.max_decompressed_bytes),
            max_fields: max_fields.unwrap_or(default.max_fields),
            max_depth: max_depth.unwrap_or(default.max_depth),
        })
    }

    #[getter]
    fn max_line_bytes(&self) -> usize {
        self.0.max_line_bytes
    }

    #[getter]
    fn max_record_bytes(&self) -> usize {
        self.0.max_record_bytes
    }

    #[getter]
    fn max_decompressed_bytes(&self) -> u64 {
        self.0.max_decompressed_bytes
    }

    #[getter]
    fn max_fields(&self) -> usize {
        self.0.max_fields
    }

    #[getter]
    fn max_depth(&self) -> usize {
        self.0.max_depth
    }

    fn __repr__(&self) -> String {
        let Limits { max_line_bytes, max_record_bytes, max_decompressed_bytes, max_fields, max_depth } = &self.0;
        format!(
            "Limits(max_line_bytes={max_line_bytes}, max_record_bytes={max_record_bytes}, \
             max_decompressed_bytes={max_decompressed_bytes}, max_fields={max_fields}, max_depth={max_depth})"
        )
    }
}

pub fn options(
    format: &str,
    year: Option<i16>,
    tz: Option<&str>,
    limits: &Limits,
    reference_ms: i64,
) -> PyResult<Options> {
    let format = match format {
        "auto" => None,
        name => Some(Format::from_name(name).ok_or_else(|| {
            let known = Format::ALL.map(Format::name).join(", ");
            PyValueError::new_err(format!("unknown format {name:?}; use auto or one of: {known}"))
        })?),
    };
    if year.is_some_and(|year| !(1..=9999).contains(&year)) {
        return Err(PyValueError::new_err("year must be between 1 and 9999"));
    }
    let zone = match tz {
        None => Zone::AssumedUtc,
        Some(name) => Zone::parse(name).ok_or_else(|| {
            PyValueError::new_err(format!("unknown time zone {name:?}; use a name like Europe/Berlin or +05:30"))
        })?,
    };
    Ok(Options {
        format,
        mixed: false,
        year,
        zone,
        reference_ms,
        max_fields: limits.max_fields,
        max_depth: limits.max_depth,
    })
}

/// Milliseconds since 1970, for years no log will see out of range.
pub fn epoch_ms(time: std::time::SystemTime) -> i64 {
    time.duration_since(std::time::UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_millis()).ok()).unwrap_or(0)
}
