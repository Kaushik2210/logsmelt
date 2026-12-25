use logsmelt_core::{Event, Key, Sink};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};

/// Builds nested dicts from the same field stream that produces JSON.
struct DictSink<'py> {
    py: Python<'py>,
    current: Bound<'py, PyDict>,
    parents: Vec<Bound<'py, PyDict>>,
}

impl<'py> DictSink<'py> {
    fn set<'k>(&self, key: impl Into<Key<'k>>, value: impl IntoPyObject<'py>) -> PyResult<()> {
        let key = match key.into() {
            Key::Fixed(name) => PyString::intern(self.py, name),
            // Interning names from the log would let it fill the interpreter's table.
            Key::FromLog(name) => PyString::new(self.py, name),
        };
        self.current.set_item(key, value)
    }
}

impl Sink for DictSink<'_> {
    type Error = PyErr;

    fn begin<'k>(&mut self, key: impl Into<Key<'k>>) -> PyResult<()> {
        let child = PyDict::new(self.py);
        self.set(key, &child)?;
        self.parents.push(std::mem::replace(&mut self.current, child));
        Ok(())
    }

    fn end(&mut self) -> PyResult<()> {
        if let Some(parent) = self.parents.pop() {
            self.current = parent;
        }
        Ok(())
    }

    fn text<'k>(&mut self, key: impl Into<Key<'k>>, value: &str) -> PyResult<()> {
        self.set(key, value)
    }

    fn int<'k>(&mut self, key: impl Into<Key<'k>>, value: i64) -> PyResult<()> {
        self.set(key, value)
    }

    fn flag<'k>(&mut self, key: impl Into<Key<'k>>, value: bool) -> PyResult<()> {
        self.set(key, value)
    }

    fn list<'k, 'v>(&mut self, key: impl Into<Key<'k>>, values: &mut dyn Iterator<Item = &'v str>) -> PyResult<()> {
        self.set(key, PyList::new(self.py, values.collect::<Vec<_>>())?)
    }
}

pub fn event_dict<'py>(py: Python<'py>, event: &Event<'_>) -> PyResult<Bound<'py, PyDict>> {
    let mut sink = DictSink { py, current: PyDict::new(py), parents: Vec::with_capacity(2) };
    event.write(&mut sink)?;
    Ok(sink.current)
}
