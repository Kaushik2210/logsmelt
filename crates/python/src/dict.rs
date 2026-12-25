use logsmelt_core::{Event, Sink};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};

/// Builds nested dicts from the same field stream that produces JSON.
struct DictSink<'py> {
    py: Python<'py>,
    current: Bound<'py, PyDict>,
    parents: Vec<(&'static str, Bound<'py, PyDict>)>,
}

impl<'py> DictSink<'py> {
    fn set(&self, key: &'static str, value: impl IntoPyObject<'py>) -> PyResult<()> {
        self.current.set_item(PyString::intern(self.py, key), value)
    }
}

impl Sink for DictSink<'_> {
    type Error = PyErr;

    fn begin(&mut self, key: &'static str) -> PyResult<()> {
        let parent = std::mem::replace(&mut self.current, PyDict::new(self.py));
        self.parents.push((key, parent));
        Ok(())
    }

    fn end(&mut self) -> PyResult<()> {
        if let Some((key, parent)) = self.parents.pop() {
            let child = std::mem::replace(&mut self.current, parent);
            self.set(key, child)?;
        }
        Ok(())
    }

    fn text(&mut self, key: &'static str, value: &str) -> PyResult<()> {
        self.set(key, value)
    }

    fn int(&mut self, key: &'static str, value: i64) -> PyResult<()> {
        self.set(key, value)
    }

    fn flag(&mut self, key: &'static str, value: bool) -> PyResult<()> {
        self.set(key, value)
    }

    fn list(&mut self, key: &'static str, values: &mut dyn Iterator<Item = &'static str>) -> PyResult<()> {
        self.set(key, PyList::new(self.py, values.collect::<Vec<_>>())?)
    }
}

pub fn event_dict<'py>(py: Python<'py>, event: &Event<'_>) -> PyResult<Bound<'py, PyDict>> {
    let mut sink = DictSink { py, current: PyDict::new(py), parents: Vec::with_capacity(2) };
    event.write(&mut sink)?;
    Ok(sink.current)
}
