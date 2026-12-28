use logsmelt_core::{Event, Key, Number, Sink, Token, Value};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};

/// Builds nested dicts from the same field stream that produces JSON.
struct DictSink<'py> {
    py: Python<'py>,
    current: Bound<'py, PyDict>,
    parents: Vec<Bound<'py, PyDict>>,
    /// The list of objects that is being filled.
    list: Option<Bound<'py, PyList>>,
}

/// A JSON object or list that is still open.
enum Open<'py> {
    Object(Bound<'py, PyDict>, Option<Bound<'py, PyString>>),
    List(Bound<'py, PyList>),
}

/// Builds the same objects as Python's own json module, without recursion.
fn json_object<'py>(py: Python<'py>, value: Value<'_>) -> PyResult<Bound<'py, PyAny>> {
    let mut open: Vec<Open<'py>> = Vec::new();
    for token in value.tokens() {
        let done = match token {
            Token::Object => {
                open.push(Open::Object(PyDict::new(py), None));
                continue;
            }
            Token::List => {
                open.push(Open::List(PyList::empty(py)));
                continue;
            }
            Token::Key(name) => {
                if let Some(Open::Object(_, key)) = open.last_mut() {
                    *key = Some(PyString::new(py, &name));
                }
                continue;
            }
            Token::EndObject | Token::EndList => match open.pop() {
                Some(Open::Object(dict, _)) => dict.into_any(),
                Some(Open::List(list)) => list.into_any(),
                None => break,
            },
            Token::Text(text) => PyString::new(py, &text).into_any(),
            Token::Number(Number::Int(number)) => number.into_pyobject(py)?.into_any(),
            Token::Number(Number::BigInt(text)) => py.get_type::<PyInt>().call1((text,))?,
            Token::Number(Number::Float(number, _)) => PyFloat::new(py, number).into_any(),
            Token::Number(Number::Unusual(text)) => PyString::new(py, text).into_any(),
            Token::Flag(flag) => PyBool::new(py, flag).to_owned().into_any(),
            Token::Null => py.None().into_bound(py),
        };
        match open.last_mut() {
            None => return Ok(done),
            Some(Open::List(list)) => list.append(done)?,
            Some(Open::Object(dict, key)) => {
                if let Some(key) = key.take() {
                    dict.set_item(key, done)?;
                }
            }
        }
    }
    Ok(py.None().into_bound(py))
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

    fn json<'k>(&mut self, key: impl Into<Key<'k>>, value: Value<'_>) -> PyResult<()> {
        self.set(key, json_object(self.py, value)?)
    }

    fn begin_list<'k>(&mut self, key: impl Into<Key<'k>>) -> PyResult<()> {
        let list = PyList::empty(self.py);
        self.set(key, &list)?;
        self.list = Some(list);
        Ok(())
    }

    fn item(&mut self) -> PyResult<()> {
        let child = PyDict::new(self.py);
        if let Some(list) = &self.list {
            list.append(&child)?;
        }
        self.parents.push(std::mem::replace(&mut self.current, child));
        Ok(())
    }

    fn end_list(&mut self) -> PyResult<()> {
        self.list = None;
        Ok(())
    }
}

pub fn event_dict<'py>(py: Python<'py>, event: &Event<'_>) -> PyResult<Bound<'py, PyDict>> {
    let mut sink = DictSink { py, current: PyDict::new(py), parents: Vec::with_capacity(2), list: None };
    event.write(&mut sink)?;
    Ok(sink.current)
}
