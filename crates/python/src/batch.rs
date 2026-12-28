use crate::PyParseError;
use crate::arrow::{ArrowEvents, Columns};
use crate::dict::event_dict;
use crate::options::{PyLimits, epoch_ms, options};
use logsmelt_core::{Event, Line, Options, Outcome, RawBatch, RawLine, Reader, Reason, parse_line};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use rayon::prelude::*;
use rayon::{ThreadPool, ThreadPoolBuilder};
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

/// Lines per unit of parallel work: enough to outweigh the hand-over.
const CHUNK_LINES: usize = 512;

#[derive(Clone)]
enum Threads {
    One,
    Shared,
    Own(Arc<ThreadPool>),
}

impl Threads {
    fn new(threads: Option<usize>) -> PyResult<Self> {
        match threads {
            None => Ok(Threads::Shared),
            Some(0) => Err(PyValueError::new_err("threads must be at least 1")),
            Some(1) => Ok(Threads::One),
            Some(n) => ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .map(|pool| Threads::Own(Arc::new(pool)))
                .map_err(|error| PyRuntimeError::new_err(error.to_string())),
        }
    }

    /// Runs `work` on chunks of lines and returns the results in input order.
    fn map<T: Send>(&self, lines: &[RawLine], work: impl Fn(&[RawLine]) -> T + Sync + Send) -> Vec<T> {
        let parallel = || lines.par_chunks(CHUNK_LINES).map(&work).collect();
        match self {
            Threads::One => vec![work(lines)],
            Threads::Shared => parallel(),
            Threads::Own(pool) => pool.install(parallel),
        }
    }
}

/// A line that could not be parsed: its position in `RawBatch::lines`.
type Failure = (usize, Reason);

/// Some lines of a file. Outputs are built when asked for, straight from the
/// file's bytes, so nothing is stored twice.
#[pyclass(frozen, module = "logsmelt")]
pub struct Batch {
    raw: RawBatch,
    options: Options,
    threads: Threads,
    failures: OnceLock<Vec<Failure>>,
}

impl Batch {
    /// Parses every line, passing events to `emit`, and remembers the failures.
    fn run<T: Send + Default>(
        &self,
        py: Python<'_>,
        emit: impl Fn(&mut T, &RawLine, &Event<'_>) + Sync + Send,
    ) -> Vec<T> {
        let results = py.detach(|| {
            self.threads.map(&self.raw.lines, |lines| {
                let mut out = T::default();
                let mut failures: Vec<(u64, Reason)> = Vec::new();
                for line in lines {
                    if let Some(reason) = self.with_line(line, |event| emit(&mut out, line, event)) {
                        failures.push((line.number, reason));
                    }
                }
                (out, failures)
            })
        });
        let mut outputs = Vec::with_capacity(results.len());
        let mut failures = Vec::new();
        for (out, failed) in results {
            outputs.push(out);
            failures.extend(failed);
        }
        self.failures.get_or_init(|| {
            // Failures are rare, so finding their positions again is cheap.
            failures
                .into_iter()
                .filter_map(|(number, reason)| {
                    Some((self.raw.lines.binary_search_by_key(&number, |line| line.number).ok()?, reason))
                })
                .collect()
        });
        outputs
    }

    fn with_line(&self, line: &RawLine, use_event: impl FnOnce(&Event<'_>)) -> Option<Reason> {
        if line.too_long {
            return Some(Reason::LineTooLong);
        }
        match parse_line(&Line::new(self.raw.bytes(line)), &self.options) {
            Outcome::Event(event) => {
                use_event(&event);
                None
            }
            Outcome::Error(error) => Some(error.reason),
        }
    }
}

#[pymethods]
impl Batch {
    /// The format of these lines, or "unknown".
    #[getter]
    fn format(&self) -> &'static str {
        self.options.format.map_or("unknown", |format| format.name())
    }

    /// Number of the first line that is not blank, counted from 1. In a CloudTrail file,
    /// records are counted instead of lines.
    #[getter]
    fn first_line(&self) -> Option<u64> {
        self.raw.lines.first().map(|line| line.number)
    }

    /// Lines that are not blank. Each one gives an event or an error.
    #[getter]
    fn line_count(&self) -> usize {
        self.raw.lines.len()
    }

    #[getter]
    fn blank_lines(&self) -> u64 {
        self.raw.blank_lines
    }

    /// Lines that could not be parsed. If the file could not be read to its end,
    /// the last item says why.
    #[getter]
    fn errors(&self, py: Python<'_>) -> PyResult<Vec<Py<PyParseError>>> {
        if self.failures.get().is_none() {
            self.run::<()>(py, |(), _, _| {});
        }
        let mut errors = Vec::new();
        for (index, reason) in self.failures.get().into_iter().flatten() {
            if let Some(line) = self.raw.lines.get(*index) {
                let raw = self.raw.bytes(line);
                errors.push(Py::new(py, PyParseError::new(py, Some(line.number), *reason, raw))?);
            }
        }
        if let Some(stop) = &self.raw.stop {
            errors.push(Py::new(py, PyParseError::new(py, Some(stop.line_number), stop.reason, &stop.raw))?);
        }
        Ok(errors)
    }

    /// The events as a list of dicts. Convenient, but the slowest output.
    fn to_dicts<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut dicts = Vec::with_capacity(self.raw.lines.len());
        for line in &self.raw.lines {
            let mut result = Ok(());
            self.with_line(line, |event| result = event_dict(py, event).map(|dict| dicts.push(dict)));
            result?;
        }
        Ok(dicts)
    }

    /// The events as JSON lines.
    fn to_jsonl<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let parts = self.run::<Vec<u8>>(py, |out, _, event| {
            event.write_json(out);
            out.push(b'\n');
        });
        PyBytes::new_with(py, parts.iter().map(Vec::len).sum(), |mut target| {
            for part in &parts {
                io::Write::write_all(&mut target, part)?;
            }
            Ok(())
        })
    }

    /// The events as an Arrow stream, for pyarrow.table(...) or polars.DataFrame(...).
    fn to_arrow(&self, py: Python<'_>) -> PyResult<ArrowEvents> {
        ArrowEvents::new(self.run::<Columns>(py, |columns, line, event| columns.push(line.number, event)))
    }

    fn __repr__(&self) -> String {
        let first = self.first_line().map_or_else(|| "None".to_owned(), |n| n.to_string());
        format!("Batch(format='{}', first_line={first}, line_count={})", self.format(), self.line_count())
    }
}

/// Yields the batches of one file, reading only as far as it is asked to.
#[pyclass(frozen, module = "logsmelt")]
pub struct BatchIterator {
    state: Mutex<(Reader, Options)>,
    threads: Threads,
}

#[pymethods]
impl BatchIterator {
    fn __iter__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    fn __next__(&self, py: Python<'_>) -> PyResult<Option<Batch>> {
        py.detach(|| {
            let mut state = self.state.lock().map_err(|_| PyRuntimeError::new_err("the reader failed earlier"))?;
            let (reader, options) = &mut *state;
            let Some(raw) = reader.next_batch()? else {
                return Ok(None);
            };
            // Once the file has shown what it is, the rest is read the same way first.
            if options.format.is_none() {
                options.format = raw.detect();
                options.mixed = true;
            }
            let threads = self.threads.clone();
            Ok(Some(Batch { raw, options: options.clone(), threads, failures: OnceLock::new() }))
        })
    }
}

/// Parse a plain or gzip file, a batch of lines at a time.
#[pyfunction]
#[pyo3(signature = (path, format="auto", *, year=None, tz=None, limits=None, threads=None))]
pub fn parse_file(
    py: Python<'_>,
    path: PathBuf,
    format: &str,
    year: Option<i16>,
    tz: Option<&str>,
    limits: Option<&PyLimits>,
    threads: Option<usize>,
) -> PyResult<BatchIterator> {
    let limits = limits.map(|limits| limits.0.clone()).unwrap_or_default();
    let mut options = options(format, year, tz, &limits, 0)?;
    let threads = Threads::new(threads)?;
    let named = |error: io::Error| io::Error::new(error.kind(), format!("{error}: {}", path.display()));
    let (reader, modified) = py.detach(|| {
        let file = File::open(&path).map_err(named)?;
        let modified = file.metadata().and_then(|m| m.modified()).map_err(named)?;
        Ok::<_, io::Error>((Reader::new(file, limits).map_err(named)?, modified))
    })?;
    options.reference_ms = epoch_ms(modified);
    Ok(BatchIterator { state: Mutex::new((reader, options)), threads })
}
