//! AWS CloudTrail records: one JSON object per event. See
//! <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html>
//!
//! The mapping follows the one OCSF publishes for CloudTrail 1.5.0, moved to 1.10.0.
use crate::event::{Class, Event, Status, User};
use crate::line::Line;
use crate::scan::{is_host_name, is_ip};
use crate::sink::{Key, Sink};
use crate::time::Stamp;
use crate::value::{self, Value};
use crate::{Options, Reason};
use std::borrow::Cow;

type Text<'a> = Option<Cow<'a, str>>;

/// What AWS writes when the user name typed at the console does not exist, because
/// it may be a password.
const HIDDEN: &str = "HIDDEN_DUE_TO_SECURITY_REASONS";

#[derive(Debug, Clone, Default)]
pub struct Trail<'a> {
    pub event_id: Text<'a>,
    shared_event_id: Text<'a>,
    pub(crate) event_type: Text<'a>,
    category: Text<'a>,
    pub operation: Text<'a>,
    pub service: Text<'a>,
    api_version: Text<'a>,
    pub request_id: Text<'a>,
    request: Option<Value<'a>>,
    response: Option<Value<'a>>,
    pub(crate) error_code: Text<'a>,
    pub(crate) error_message: Text<'a>,
    pub region: Text<'a>,
    /// The account that received the event.
    pub account: Text<'a>,
    pub identity: Identity<'a>,
    pub source: Source<'a>,
    pub user_agent: Text<'a>,
    resources: Vec<Resource<'a>>,
    /// The user or group that was changed.
    pub(crate) target_user: Text<'a>,
    pub group: Text<'a>,
    policy: Option<(&'static str, Cow<'a, str>)>,
    pub is_mfa: Option<bool>,
    other_activity: bool,
    /// Everything that has no place above.
    rest: Object<'a>,
}

/// Who made the request.
#[derive(Debug, Clone, Default)]
pub struct Identity<'a> {
    pub kind: Text<'a>,
    pub name: Text<'a>,
    pub uid: Text<'a>,
    uid_alt: Text<'a>,
    pub account: Text<'a>,
    pub application: Text<'a>,
    pub provider: Text<'a>,
    pub credential: Text<'a>,
    pub session_issuer: Text<'a>,
    pub session_is_mfa: Option<bool>,
    session_created: Option<i64>,
    role: Option<Role<'a>>,
}

#[derive(Debug, Clone, Default)]
struct Role<'a> {
    name: Text<'a>,
    uid: Text<'a>,
    uid_alt: Text<'a>,
    account: Text<'a>,
}

#[derive(Debug, Clone, Default)]
pub struct Source<'a> {
    pub ip: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub name: Text<'a>,
    pub uid: Text<'a>,
}

#[derive(Debug, Clone)]
struct Resource<'a> {
    uid: Cow<'a, str>,
    kind: Text<'a>,
    account: Text<'a>,
}

/// An object whose members are taken one by one. What is left can be written.
#[derive(Debug, Clone, Default)]
struct Object<'a> {
    members: Vec<(Cow<'a, str>, Value<'a>, bool)>,
    /// Objects that were taken, if something is left in them.
    children: Vec<(&'static str, Object<'a>)>,
}

impl<'a> Object<'a> {
    fn new(value: Value<'a>) -> Option<Self> {
        let members = value.members()?.map(|(name, value)| (name, value, false)).collect();
        Some(Self { members, children: Vec::new() })
    }

    /// Reads a member and marks it as taken if `read` can use it. A null says
    /// nothing, so it need not be kept.
    fn take<T>(&mut self, name: &str, read: impl FnOnce(Value<'a>) -> Option<T>) -> Option<T> {
        let (_, value, taken) = self.members.iter_mut().find(|(other, ..)| other == name)?;
        let result = if value.is_null() { None } else { read(*value) };
        *taken = result.is_some() || value.is_null();
        result
    }

    fn text(&mut self, name: &str) -> Text<'a> {
        self.take(name, |value| value.text().filter(|text| !text.is_empty()))
    }

    fn json(&mut self, name: &str) -> Option<Value<'a>> {
        self.take(name, Some)
    }

    /// Reads from the object in a member, and keeps what is left of it.
    fn within<T>(&mut self, name: &'static str, read: impl FnOnce(&mut Object<'a>) -> T) -> Option<T> {
        let mut child = self.take(name, Object::new)?;
        let result = read(&mut child);
        if !child.is_empty() {
            self.children.push((name, child));
        }
        Some(result)
    }

    fn is_empty(&self) -> bool {
        self.children.is_empty() && self.members.iter().all(|(.., taken)| *taken)
    }

    /// Goes only as deep as `within` was nested.
    fn write<S: Sink>(&self, name: &'static str, sink: &mut S) -> Result<(), S::Error> {
        if self.is_empty() {
            return Ok(());
        }
        // An object of its own, so that no name in the log can pose as one of ours.
        sink.begin(name)?;
        for (name, value, _) in self.members.iter().filter(|(.., taken)| !taken) {
            sink.json(Key::FromLog(name), *value)?;
        }
        for (name, child) in &self.children {
            child.write(name, sink)?;
        }
        sink.end()
    }
}

/// True if the text starts like a JSON object.
pub fn starts(text: &str) -> bool {
    text.trim_start().starts_with('{')
}

/// True for a complete record. Other AWS services send records that look alike, but
/// without a time or with another major version.
pub fn recognises(text: &str) -> bool {
    let Ok(checked) = value::read(text, usize::MAX, usize::MAX) else { return false };
    let Some(mut record) = Object::new(checked.value) else { return false };
    let has_name = record.text("eventName").is_some() && record.text("eventSource").is_some();
    is_supported(&mut record) == Some(true)
        && record.take("eventTime", time_stamp).is_some()
        && record.text("awsRegion").is_some()
        && (has_name || record.json("insightDetails").is_some())
}

/// AWS adds fields within a major version, and recommends comparing the major version
/// for equality.
fn is_supported(record: &mut Object<'_>) -> Option<bool> {
    record.take("eventVersion", |value| value.plain_text()?.split_once('.').map(|(major, _)| major == "1"))
}

fn time_stamp<'a>(value: Value<'a>) -> Option<Stamp<'a>> {
    let text = value.plain_text().filter(|text| text.as_bytes().first().is_some_and(u8::is_ascii_digit))?;
    Stamp::take(text).filter(|(_, rest)| rest.is_empty()).map(|(stamp, _)| stamp)
}

pub fn parse<'a>(text: &'a str, line: &'a Line<'a>, options: &Options) -> Result<Event<'a>, Reason> {
    if !starts(text) {
        return Err(Reason::MissingHeader);
    }
    let checked = value::read(text, options.max_depth, options.max_fields)?;
    let mut record = Object::new(checked.value).ok_or(Reason::MissingHeader)?;
    let version = record.take("eventVersion", Value::plain_text).ok_or(Reason::MissingFields)?;
    if is_supported(&mut record) != Some(true) {
        return Err(Reason::UnsupportedVersion);
    }
    record.take("eventTime", Value::text).ok_or(Reason::MissingFields)?;
    let time = record.take("eventTime", time_stamp).and_then(|stamp| stamp.resolve(options));

    let mut event = Event::new(line, time.ok_or(Reason::BadTimestamp)?);
    // Line endings between the parts of a record are harmless.
    event.warnings.control_characters = checked.control;
    event.warnings.undecoded_escape = checked.undecodable;
    event.severity_id = 1;
    event.log_version = Some(version);
    let mut trail = Box::new(Trail {
        event_id: record.text("eventID"),
        shared_event_id: record.text("sharedEventID"),
        event_type: record.text("eventType"),
        category: record.text("eventCategory"),
        operation: record.text("eventName"),
        error_code: record.text("errorCode"),
        error_message: record.text("errorMessage"),
        region: record.text("awsRegion"),
        account: record.text("recipientAccountId"),
        ..Trail::default()
    });
    let identity = record.within("userIdentity", Identity::read);
    let has_identity = identity.is_some();
    trail.identity = identity.unwrap_or_default();
    // Without a call there is no request or response either, only fields without a place.
    if trail.operation.is_some() {
        trail.service = record.text("eventSource");
        trail.api_version = record.text("apiVersion");
        trail.request_id = record.text("requestID");
        trail.request = trail.request_id.as_ref().and_then(|_| record.json("requestParameters"));
        trail.response = record.json("responseElements");
    }
    // OCSF's classes require a call and where it came from.
    if trail.operation.is_some()
        && let Some(source) = Source::read(&mut record)
    {
        trail.source = source;
        trail.user_agent = record.text("userAgent");
        trail.resources = record.take("resources", resources).unwrap_or_default();
        trail.classify(&mut event, &mut record);
    }
    if (has_identity || event.class != Class::Base) && trail.identity.is_unnamed() {
        trail.identity.name = Some(Cow::Borrowed("unknown"));
        event.user_missing = true;
    }
    trail.rest = record;
    event.trail = Some(trail);
    Ok(event)
}

impl<'a> Trail<'a> {
    fn classify(&mut self, event: &mut Event<'a>, record: &mut Object<'a>) {
        let name = self.operation.clone().unwrap_or_default();
        let name = name.as_ref();
        event.status = match &self.error_code {
            Some(_) => Some(Status::Failure),
            // Service events are not requests.
            None => self.event_type.as_deref().is_some_and(|kind| kind == "AwsApiCall").then_some(Status::Success),
        };
        event.class = Class::ApiActivity;
        let activity = match self.service.as_deref() {
            Some("signin.amazonaws.com") if name == "ConsoleLogin" => {
                event.class = Class::Authentication;
                // The response only repeats the result.
                let result = self.response.and_then(Object::new).and_then(|mut response| response.text(name));
                event.status = match result.as_deref() {
                    Some("Success") if self.error_code.is_none() => Some(Status::Success),
                    Some("Failure") => Some(Status::Failure),
                    _ => event.status,
                };
                self.is_mfa = record.within("additionalEventData", |data| data.take("MFAUsed", yes_or_no)).flatten();
                Some(1)
            }
            Some("iam.amazonaws.com") => match iam_change(name) {
                Some((class, activity)) if self.read_target(class, event.status) => {
                    event.class = class;
                    activity
                }
                _ => api_activity(name),
            },
            _ => api_activity(name),
        };
        self.other_activity = activity.is_none();
        event.activity_id = activity.unwrap_or(99);
    }

    /// Finds the user or group that the call changes.
    fn read_target(&mut self, class: Class, status: Option<Status<'_>>) -> bool {
        // They stay in the request too, so this looks at a copy.
        let mut request = self.request.and_then(Object::new).unwrap_or_default();
        let user = request.text("userName");
        let policy = request.text("policyArn").map(|arn| ("uid", arn));
        let policy = policy.or_else(|| request.text("policyName").map(|name| ("name", name)));
        if class == Class::GroupManagement {
            self.group = request.text("groupName");
            self.target_user = user;
        } else {
            self.target_user = user.or_else(|| self.own_name(status));
        }
        let found = if class == Class::GroupManagement { &self.group } else { &self.target_user };
        if found.is_some() {
            self.policy = policy;
            return true;
        }
        self.target_user = None;
        false
    }

    /// The caller, for calls that change the caller unless told otherwise. When a call
    /// was refused, the name may only be missing from the record.
    fn own_name(&self, status: Option<Status<'_>>) -> Text<'a> {
        let own = matches!(
            self.operation.as_deref(),
            Some("ChangePassword" | "CreateAccessKey" | "DeleteAccessKey" | "UpdateAccessKey" | "DeactivateMFADevice")
        );
        let is_user = self.identity.kind.as_deref() == Some("IAMUser");
        if own && is_user && status == Some(Status::Success) { self.identity.name.clone() } else { None }
    }

    /// The user the event is about.
    pub(crate) fn user(&self, class: Class) -> User<'_> {
        match class {
            Class::Authentication => self.identity.user(),
            Class::UserManagement => User { name: self.target_user.as_deref(), uid: None },
            _ => User::default(),
        }
    }

    pub(crate) fn activity_name(&self) -> Option<&str> {
        self.operation.as_deref().filter(|_| self.other_activity)
    }

    pub(crate) fn message(&self) -> &str {
        self.operation.as_deref().or(self.event_type.as_deref()).unwrap_or_default()
    }

    /// The parameters of the request, as JSON.
    pub fn request_json(&self) -> Option<String> {
        json_text(self.request?)
    }

    /// The response, as JSON.
    pub fn response_json(&self) -> Option<String> {
        json_text(self.response?)
    }

    pub(crate) fn write_product<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.text("vendor_name", "AWS")?;
        named(sink, "feature", "name", &self.category)
    }

    pub(crate) fn write_metadata<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        text(sink, "uid", &self.event_id)?;
        text(sink, "correlation_uid", &self.shared_event_id)
    }

    pub(crate) fn write<S: Sink>(&self, class: Class, sink: &mut S) -> Result<(), S::Error> {
        self.identity.write_actor(sink)?;
        match class {
            Class::Authentication => {
                self.identity.write_user(sink)?;
                named(sink, "service", "name", &self.service)?;
            }
            Class::UserManagement => named(sink, "user", "name", &self.target_user)?,
            Class::GroupManagement => {
                named(sink, "group", "name", &self.group)?;
                if self.target_user.is_some() {
                    sink.begin_list("users")?;
                    sink.item()?;
                    text(sink, "name", &self.target_user)?;
                    sink.end()?;
                    sink.end_list()?;
                }
            }
            _ => {}
        }
        if let Some((key, policy)) = &self.policy {
            sink.begin_list("policies")?;
            sink.item()?;
            sink.text(*key, policy)?;
            sink.end()?;
            sink.end_list()?;
        }
        if let Some(is_mfa) = self.is_mfa {
            sink.flag("is_mfa", is_mfa)?;
        }
        if self.operation.is_some() {
            self.write_api(sink)?;
        }
        sink.begin("cloud")?;
        sink.text("provider", "AWS")?;
        text(sink, "region", &self.region)?;
        named(sink, "account", "uid", &self.account)?;
        sink.end()?;
        self.source.write(sink)?;
        named(sink, "http_request", "user_agent", &self.user_agent)?;
        if !self.resources.is_empty() {
            sink.begin_list("resources")?;
            for resource in &self.resources {
                sink.item()?;
                sink.text("uid", &resource.uid)?;
                text(sink, "type", &resource.kind)?;
                if resource.account.is_some() {
                    sink.begin("owner")?;
                    named(sink, "account", "uid", &resource.account)?;
                    sink.end()?;
                }
                sink.end()?;
            }
            sink.end_list()?;
        }
        Ok(())
    }

    fn write_api<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        sink.begin("api")?;
        text(sink, "operation", &self.operation)?;
        named(sink, "service", "name", &self.service)?;
        text(sink, "version", &self.api_version)?;
        if self.request_id.is_some() {
            sink.begin("request")?;
            text(sink, "uid", &self.request_id)?;
            json(sink, "data", self.request)?;
            sink.end()?;
        }
        if self.response.is_some() || self.error_code.is_some() || self.error_message.is_some() {
            sink.begin("response")?;
            text(sink, "error", &self.error_code)?;
            text(sink, "error_message", &self.error_message)?;
            json(sink, "data", self.response)?;
            sink.end()?;
        }
        sink.end()
    }

    pub(crate) fn write_unmapped<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        self.rest.write("record", sink)
    }
}

impl<'a> Identity<'a> {
    /// <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html>
    fn read(from: &mut Object<'a>) -> Self {
        let mut identity = Self {
            name: from.take("userName", |value| value.text().filter(|name| !name.is_empty() && name != HIDDEN)),
            uid: from.text("arn"),
            account: from.text("accountId"),
            application: from.text("invokedBy"),
            provider: from.text("identityProvider"),
            credential: from.text("accessKeyId"),
            ..Self::default()
        };
        let principal = from.text("principalId");
        if identity.uid.is_some() {
            identity.uid_alt = principal;
        } else {
            identity.uid = principal;
        }
        // The type describes the user. An AWS service has none.
        if identity.has_user() || identity.application.is_none() {
            identity.kind = from.text("type");
        }
        from.within("sessionContext", |context| identity.read_session(context));
        identity
    }

    fn read_session(&mut self, context: &mut Object<'a>) {
        context.within("attributes", |attributes| {
            self.session_is_mfa = attributes.take("mfaAuthenticated", yes_or_no);
            self.session_created = attributes.take("creationDate", |value| time_stamp(value)?.utc_ms());
        });
        context.within("sessionIssuer", |issuer| {
            self.session_issuer = issuer.text("arn");
            // Only a role is one. The issuer of a federated user is a user or root.
            if issuer.take("type", |value| (value.plain_text()? == "Role").then_some(())).is_some() {
                self.role = Some(Role {
                    name: issuer.text("userName"),
                    uid: self.session_issuer.clone(),
                    uid_alt: issuer.text("principalId"),
                    account: issuer.text("accountId"),
                });
            }
        });
        context.within("webIdFederationData", |data| {
            if self.provider.is_none() {
                self.provider = data.text("federatedProvider");
            }
        });
    }

    /// OCSF wants a name, an identifier or an account for a user.
    fn has_user(&self) -> bool {
        self.name.is_some() || self.uid.is_some() || self.account.is_some()
    }

    fn is_unnamed(&self) -> bool {
        !self.has_user() && self.application.is_none()
    }

    pub(crate) fn user(&self) -> User<'_> {
        User { name: self.name.as_deref(), uid: self.uid.as_deref() }
    }

    fn write_user<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if !self.has_user() {
            return Ok(());
        }
        sink.begin("user")?;
        text(sink, "name", &self.name)?;
        text(sink, "uid", &self.uid)?;
        text(sink, "uid_alt", &self.uid_alt)?;
        if self.kind.is_some() {
            // AWS has its own types, so 99 (Other) with the name.
            sink.int("type_id", 99)?;
            text(sink, "type", &self.kind)?;
        }
        named(sink, "account", "uid", &self.account)?;
        sink.end()
    }

    fn has_session(&self) -> bool {
        self.credential.is_some()
            || self.session_issuer.is_some()
            || self.session_is_mfa.is_some()
            || self.session_created.is_some()
    }

    /// An identity provider alone does not make an actor.
    pub(crate) fn is_actor(&self) -> bool {
        self.has_user() || self.has_session() || self.application.is_some()
    }

    fn write_actor<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if !self.is_actor() {
            return Ok(());
        }
        sink.begin("actor")?;
        self.write_user(sink)?;
        if self.has_session() {
            sink.begin("session")?;
            if let Some(created) = self.session_created {
                sink.int("created_time", created)?;
            }
            text(sink, "credential_uid", &self.credential)?;
            if let Some(is_mfa) = self.session_is_mfa {
                sink.flag("is_mfa", is_mfa)?;
            }
            text(sink, "issuer", &self.session_issuer)?;
            sink.end()?;
        }
        if let Some(role) = self.role.as_ref().filter(|role| role.name.is_some() || role.uid.is_some()) {
            sink.begin("iam_role")?;
            text(sink, "name", &role.name)?;
            text(sink, "uid", &role.uid)?;
            text(sink, "uid_alt", &role.uid_alt)?;
            named(sink, "account", "uid", &role.account)?;
            sink.end()?;
        }
        named(sink, "application", "name", &self.application)?;
        named(sink, "idp", "name", &self.provider)?;
        sink.end()
    }
}

impl<'a> Source<'a> {
    fn read(record: &mut Object<'a>) -> Option<Self> {
        let mut source = Self {
            ip: record.take("sourceIPAddress", |value| value.plain_text().filter(|text| is_ip(text))),
            ..Self::default()
        };
        if source.ip.is_none() {
            let domain = |text: &&str| is_host_name(text) && text.contains('.');
            source.domain = record.take("sourceIPAddress", |value| value.plain_text().filter(domain));
        }
        if source.ip.is_none() && source.domain.is_none() {
            source.name = record.text("sourceIPAddress");
        }
        source.uid = record.text("vpcEndpointId");
        let found = source.ip.is_some() || source.domain.is_some() || source.name.is_some() || source.uid.is_some();
        found.then_some(source)
    }

    fn write<S: Sink>(&self, sink: &mut S) -> Result<(), S::Error> {
        if self.ip.is_none() && self.domain.is_none() && self.name.is_none() && self.uid.is_none() {
            return Ok(());
        }
        sink.begin("src_endpoint")?;
        for (key, value) in [("ip", self.ip), ("domain", self.domain)] {
            if let Some(value) = value {
                sink.text(key, value)?;
            }
        }
        text(sink, "name", &self.name)?;
        text(sink, "uid", &self.uid)?;
        sink.end()
    }
}

/// All of them or none, so that a list is never split over two places.
fn resources<'a>(value: Value<'a>) -> Option<Vec<Resource<'a>>> {
    let read = |item: Value<'a>| {
        let mut item = Object::new(item)?;
        let resource = Resource { uid: item.text("ARN")?, kind: item.text("type"), account: item.text("accountId") };
        item.is_empty().then_some(resource)
    };
    value.items()?.map(read).collect()
}

/// AWS writes both of these as text.
fn yes_or_no(value: Value<'_>) -> Option<bool> {
    match value.plain_text() {
        Some("true" | "Yes") => Some(true),
        Some("false" | "No") => Some(false),
        Some(_) => None,
        None => value.flag(),
    }
}

/// OCSF has a number for four kinds of calls and for lists. The first word of the name
/// tells them apart. OCSF's own mapping looks for these words anywhere in the name.
fn api_activity(name: &str) -> Option<i64> {
    match first_word(name.strip_prefix("Batch").unwrap_or(name)) {
        "Create" | "Run" | "Generate" => Some(1),
        "Get" | "Describe" | "Head" | "Lookup" | "Search" | "Query" | "Scan" | "Select" | "Read" => Some(2),
        "Update" | "Put" | "Modify" | "Add" | "Remove" | "Set" | "Start" | "Stop" | "Attach" | "Detach"
        | "Associate" | "Disassociate" | "Tag" | "Untag" | "Enable" | "Disable" | "Register" | "Deregister" => Some(3),
        "Delete" | "Terminate" => Some(4),
        "List" => Some(5),
        _ => None,
    }
}

fn first_word(name: &str) -> &str {
    let end = name.bytes().skip(1).position(|b| !b.is_ascii_lowercase());
    end.and_then(|end| name.get(..end.saturating_add(1))).unwrap_or(name)
}

/// The IAM calls that change a user or a group. The inner None is an activity that
/// OCSF has no number for.
fn iam_change(name: &str) -> Option<(Class, Option<i64>)> {
    let user = |activity| Some((Class::UserManagement, activity));
    let group = |activity| Some((Class::GroupManagement, activity));
    match name {
        "CreateUser" => user(Some(1)),
        "UpdateUser" | "TagUser" | "UntagUser" => user(Some(2)),
        "DeleteUser" => user(Some(3)),
        "ChangePassword" => user(Some(8)),
        "UpdateLoginProfile" => user(Some(9)),
        "AttachUserPolicy" | "PutUserPolicy" => user(Some(10)),
        "DetachUserPolicy" | "DeleteUserPolicy" => user(Some(11)),
        "EnableMFADevice" => user(Some(12)),
        "DeactivateMFADevice" => user(Some(13)),
        "CreateAccessKey" => user(Some(18)),
        "DeleteAccessKey" => user(Some(19)),
        "CreateLoginProfile"
        | "DeleteLoginProfile"
        | "UpdateAccessKey"
        | "PutUserPermissionsBoundary"
        | "DeleteUserPermissionsBoundary" => user(None),
        "AddUserToGroup" => group(Some(3)),
        "RemoveUserFromGroup" => group(Some(4)),
        "DeleteGroup" => group(Some(5)),
        "CreateGroup" => group(Some(6)),
        "UpdateGroup" => group(Some(9)),
        "AttachGroupPolicy" | "PutGroupPolicy" => group(Some(10)),
        "DetachGroupPolicy" | "DeleteGroupPolicy" => group(Some(11)),
        _ => None,
    }
}

fn text<S: Sink>(sink: &mut S, key: &'static str, value: &Text<'_>) -> Result<(), S::Error> {
    value.as_ref().map_or(Ok(()), |value| sink.text(key, value))
}

fn json<S: Sink>(sink: &mut S, key: &'static str, value: Option<Value<'_>>) -> Result<(), S::Error> {
    value.map_or(Ok(()), |value| sink.json(key, value))
}

/// An object with one field.
fn named<S: Sink>(sink: &mut S, key: &'static str, field: &'static str, value: &Text<'_>) -> Result<(), S::Error> {
    if value.is_none() {
        return Ok(());
    }
    sink.begin(key)?;
    text(sink, field, value)?;
    sink.end()
}

fn json_text(value: Value<'_>) -> Option<String> {
    let mut out = Vec::new();
    crate::json::write_value(&mut out, value);
    String::from_utf8(out).ok()
}
