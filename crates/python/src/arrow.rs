use arrow_array::builder::{BooleanBuilder, Int32Builder, Int64Builder, StringBuilder, TimestampMillisecondBuilder};
use arrow_array::{Array, ArrayIterator, ArrayRef, RecordBatch, StructArray, TimestampMillisecondArray};
use arrow_schema::{ArrowError, DataType, Field, FieldRef, Schema, SchemaRef, TimeUnit};
use logsmelt_core::{Event, Http, OCSF_VERSION, Trail, Url};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::PyCapsule;
use pyo3_arrow::ffi::to_stream_pycapsule;
use std::sync::Arc;

/// Events as an Arrow stream. Pass it to pyarrow.table(...) or polars.DataFrame(...).
#[pyclass(frozen, module = "logsmelt")]
pub struct ArrowEvents {
    schema: SchemaRef,
    batches: Vec<RecordBatch>,
}

impl ArrowEvents {
    pub fn new(parts: Vec<Columns>) -> PyResult<Self> {
        let failed = |error: ArrowError| PyRuntimeError::new_err(error.to_string());
        let schema = Columns::default().finish().map_err(failed)?.schema();
        let batches = parts.into_iter().map(Columns::finish).collect::<Result<_, _>>().map_err(failed)?;
        Ok(Self { schema, batches })
    }
}

#[pymethods]
impl ArrowEvents {
    #[pyo3(signature = (requested_schema=None))]
    fn __arrow_c_stream__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyCapsule>>,
    ) -> PyResult<Bound<'py, PyCapsule>> {
        let field: FieldRef = Arc::new(Field::new_struct("", self.schema.fields().clone(), false));
        let arrays: Vec<ArrayRef> =
            self.batches.iter().map(|batch| Arc::new(StructArray::from(batch.clone())) as ArrayRef).collect();
        let stream = Box::new(ArrayIterator::new(arrays.into_iter().map(Ok), field));
        Ok(to_stream_pycapsule(py, stream, requested_schema)?)
    }

    fn __len__(&self) -> usize {
        self.batches.iter().map(RecordBatch::num_rows).sum()
    }
}

/// Epoch milliseconds, marked as UTC.
struct TimeBuilder(TimestampMillisecondBuilder);

impl Default for TimeBuilder {
    fn default() -> Self {
        let utc = DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into()));
        Self(TimestampMillisecondBuilder::new().with_data_type(utc))
    }
}

impl TimeBuilder {
    fn append_option(&mut self, value: Option<i64>) {
        self.0.append_option(value);
    }

    fn finish(&mut self) -> TimestampMillisecondArray {
        self.0.finish()
    }
}

/// Declares each column once: its name, its builder and where its value comes from.
macro_rules! columns {
    ($line:ident, $event:ident; $($name:ident: $builder:ident = $value:expr;)*) => {
        #[derive(Default)]
        pub struct Columns {
            $($name: $builder,)*
        }

        impl Columns {
            pub fn push(&mut self, $line: u64, $event: &Event<'_>) {
                $(self.$name.append_option($value);)*
            }

            fn finish(mut self) -> Result<RecordBatch, ArrowError> {
                let arrays: Vec<(&str, ArrayRef)> = vec![$((stringify!($name), Arc::new(self.$name.finish())),)*];
                // Every column may be null, so the schema never depends on the data.
                let fields: Vec<Field> = arrays
                    .iter()
                    .map(|(name, array)| Field::new(*name, array.data_type().clone(), true))
                    .collect();
                let arrays = arrays.into_iter().map(|(_, array)| array).collect();
                RecordBatch::try_new(Arc::new(Schema::new(fields)), arrays)
            }
        }
    };
}

columns! {
    line, event;
    line_number: Int64Builder = i64::try_from(line).ok();
    time: TimeBuilder = Some(event.time.epoch_ms);
    timezone_offset: Int32Builder = event.time.offset_minutes;
    class_uid: Int32Builder = small(event.class.uid());
    category_uid: Int32Builder = small(event.class.category_uid());
    activity_id: Int32Builder = small(event.activity_id);
    activity_name: StringBuilder = event.activity_name();
    type_uid: Int64Builder = Some(event.type_uid());
    severity_id: Int32Builder = small(event.severity_id);
    status_id: Int32Builder = event.status.and_then(|status| small(status.id()));
    status: StringBuilder = event.status.map(|status| status.name());
    status_code: StringBuilder = event.status_code();
    status_detail: StringBuilder = event.status_detail();
    count: Int64Builder = event.count.map(i64::from);
    message: StringBuilder = Some(event.message());
    event_uid: StringBuilder = trail(event).and_then(|trail| trail.event_id.as_deref());
    event_code: StringBuilder = event.code();
    product_name: StringBuilder = Some(event.product());
    product_vendor_name: StringBuilder = event.vendor();
    log_provider: StringBuilder = event.program;
    log_facility: StringBuilder = event.facility_name();
    original_time: StringBuilder = event.time.original;
    device_hostname: StringBuilder = event.device().hostname;
    device_ip: StringBuilder = event.device().ip;
    user_name: StringBuilder = event.user().name;
    user_uid: StringBuilder = event.user().uid;
    actor_user_name: StringBuilder = event.actor().name;
    actor_user_uid: StringBuilder = event.actor().uid;
    actor_user_type: StringBuilder = trail(event).and_then(|trail| trail.identity.kind.as_deref());
    actor_user_account_uid: StringBuilder = trail(event).and_then(|trail| trail.identity.account.as_deref());
    actor_session_credential_uid: StringBuilder = trail(event).and_then(|trail| trail.identity.credential.as_deref());
    actor_session_issuer: StringBuilder = trail(event).and_then(|trail| trail.identity.session_issuer.as_deref());
    actor_session_is_mfa: BooleanBuilder = trail(event).and_then(|trail| trail.identity.session_is_mfa);
    actor_application_name: StringBuilder = trail(event).and_then(|trail| trail.identity.application.as_deref());
    group_name: StringBuilder = trail(event).and_then(|trail| trail.group.as_deref());
    is_mfa: BooleanBuilder = trail(event).and_then(|trail| trail.is_mfa);
    src_ip: StringBuilder = event.src.ip.or(trail(event).and_then(|trail| trail.source.ip));
    src_domain: StringBuilder = trail(event).and_then(|trail| trail.source.domain);
    src_hostname: StringBuilder = event.src.hostname;
    src_port: Int32Builder = event.src.port.map(i32::from);
    dst_ip: StringBuilder = event.destination().ip;
    dst_hostname: StringBuilder = event.destination().hostname;
    dst_port: Int32Builder = event.destination().port.map(i32::from);
    service_name: StringBuilder = event.service;
    auth_protocol: StringBuilder = event.over_ssh.then_some("SSH");
    action: StringBuilder = event.wrapped.as_ref().and_then(|wrapped| wrapped.action());
    protocol_name: StringBuilder = event.wrapped.as_ref().and_then(|wrapped| wrapped.protocol_name());
    app_protocol_name: StringBuilder = event.wrapped.as_ref().and_then(|wrapped| wrapped.application_protocol());
    http_method: StringBuilder = http(event).and_then(|http| http.known_method());
    http_version: StringBuilder = http(event).and_then(|http| http.version.as_deref());
    url_string: StringBuilder = url(event).and_then(|url| url.full.as_deref());
    url_hostname: StringBuilder = url(event).and_then(|url| url.hostname);
    url_path: StringBuilder = url(event).and_then(|url| url.path.as_deref());
    url_query_string: StringBuilder = url(event).and_then(|url| url.query.as_deref());
    referrer: StringBuilder = http(event).and_then(|http| http.referrer.as_deref());
    user_agent: StringBuilder = user_agent(event);
    http_response_code: Int32Builder = http(event).map(|http| http.status.into());
    http_response_body_length: Int64Builder = http(event).map(|http| http.body_length);
    api_operation: StringBuilder = trail(event).and_then(|trail| trail.operation.as_deref());
    api_service_name: StringBuilder = trail(event).and_then(|trail| trail.service.as_deref());
    api_request_uid: StringBuilder = trail(event).and_then(|trail| trail.request_id.as_deref());
    api_request_data: StringBuilder = trail(event).and_then(|trail| trail.request_json());
    api_response_data: StringBuilder = trail(event).and_then(|trail| trail.response_json());
    cloud_provider: StringBuilder = trail(event).map(|_| "AWS");
    cloud_region: StringBuilder = trail(event).and_then(|trail| trail.region.as_deref());
    cloud_account_uid: StringBuilder = trail(event).and_then(|trail| trail.account.as_deref());
    ocsf_version: StringBuilder = Some(OCSF_VERSION);
    raw_data: StringBuilder = Some(event.raw);
    unmapped: StringBuilder = unmapped_json(event);
}

fn http<'e, 'a>(event: &'e Event<'a>) -> Option<&'e Http<'a>> {
    event.http.as_deref()
}

fn url<'e, 'a>(event: &'e Event<'a>) -> Option<&'e Url<'a>> {
    http(event)?.url.as_ref()
}

fn trail<'e, 'a>(event: &'e Event<'a>) -> Option<&'e Trail<'a>> {
    event.trail.as_deref()
}

fn user_agent<'e>(event: &'e Event<'_>) -> Option<&'e str> {
    match trail(event) {
        Some(trail) => trail.user_agent.as_deref(),
        None => http(event)?.user_agent.as_deref(),
    }
}

fn small(value: i64) -> Option<i32> {
    i32::try_from(value).ok()
}

fn unmapped_json(event: &Event<'_>) -> Option<String> {
    let mut out = Vec::new();
    event.write_unmapped_json(&mut out);
    String::from_utf8(out).ok()
}
