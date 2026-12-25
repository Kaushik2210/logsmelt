//! Linux-PAM messages, which any program using PAM can log.
use super::remote;
use crate::event::{Class, Event, Status, User};
use crate::scan::is_number;

const LOGON: i64 = 1;
const LOGOFF: i64 = 2;

/// `pam_unix(sshd:auth): `
pub struct Prefix<'a> {
    module: &'a str,
    service: &'a str,
    message: &'a str,
}

impl<'a> Prefix<'a> {
    pub fn take(text: &'a str) -> Option<Self> {
        if !text.starts_with("pam_") {
            return None;
        }
        let (head, message) = text.split_once("): ")?;
        let (module, place) = head.split_once('(')?;
        let (service, _kind) = place.rsplit_once(':')?;
        if head.contains(' ') || service.is_empty() {
            return None;
        }
        Some(Self { module, service, message })
    }
}

pub fn parse<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    if let Some(prefix) = Prefix::take(message) {
        let understood = session(prefix.message, event) || failure(prefix.message, event);
        if understood {
            event.product = "Linux-PAM";
            event.service = Some(prefix.service);
            event.extra.push(("pam_module", prefix.module));
        }
        return understood;
    }
    more_failures(message, event)
}

/// `session opened for user NAME(uid=N) by NAME(uid=N)`, `session closed for user NAME`
fn session<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    if let Some(name) = message.strip_prefix("session closed for user ") {
        event.activity_id = LOGOFF;
        event.code = "pam_session_closed";
        event.user = with_uid(name);
    } else if let Some((user, by)) =
        message.strip_prefix("session opened for user ").and_then(|rest| rest.rsplit_once(" by "))
    {
        event.activity_id = LOGON;
        event.code = "pam_session_opened";
        event.user = with_uid(user);
        event.actor = with_uid(by);
        if event.actor.name == Some("") {
            event.actor.name = None;
        }
    } else {
        return false;
    }
    event.class = Class::Authentication;
    event.status = Some(Status::Success);
    true
}

/// `NAME(uid=N)` or `NAME`
fn with_uid(text: &str) -> User<'_> {
    let split = text.strip_suffix(')').and_then(|t| t.rsplit_once("(uid="));
    match split {
        Some((name, uid)) if is_number(uid) => User { name: Some(name), uid: Some(uid) },
        _ => User::named(text),
    }
}

fn failure<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let Some(fields) = message.strip_prefix("authentication failure; ") else {
        return false;
    };
    failure_fields(fields, event, "pam_auth_failure")
}

/// `PAM 2 more authentication failures; logname=...`
fn more_failures<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let rest = message.strip_prefix("PAM ")?;
        let (count, rest) = rest.split_once(" more authentication failure")?;
        let fields = rest.strip_prefix("s; ").or_else(|| rest.strip_prefix("; "))?;
        if !is_number(count) {
            return None;
        }
        Some((count.parse().ok()?, fields))
    };
    let Some((count, fields)) = found() else {
        return false;
    };
    if !failure_fields(fields, event, "pam_more_failures") {
        return false;
    }
    event.product = "Linux-PAM";
    event.count = Some(count);
    true
}

/// pam_unix writes these in a fixed order, with the attempted user last. Reading
/// them in that order means the user name cannot replace an earlier field.
fn failure_fields<'a>(text: &'a str, event: &mut Event<'a>, code: &'static str) -> bool {
    let found = || {
        let rest = text.strip_prefix("logname=")?;
        let (logname, rest) = rest.split_once(" uid=")?;
        let (uid, rest) = rest.split_once(" euid=")?;
        let (euid, rest) = rest.split_once(" tty=")?;
        let (tty, rest) = rest.split_once(" ruser=")?;
        let (ruser, rest) = rest.split_once(" rhost=")?;
        let (rhost, user) = match rest.split_once(" user=") {
            Some((rhost, user)) => (rhost, Some(user)),
            None => (rest, None),
        };
        Some((logname, uid, euid, tty, ruser, rhost.trim_end_matches(' '), user))
    };
    let Some((logname, uid, euid, tty, ruser, rhost, user)) = found() else {
        return false;
    };
    event.class = Class::Authentication;
    event.activity_id = LOGON;
    event.code = code;
    event.status = Some(Status::Failure);
    event.status_detail = Some("authentication failure");
    // The class requires a user, but pam_unix leaves it out for unknown accounts.
    event.user = User::named(user.unwrap_or("unknown"));
    event.user_missing = user.is_none();
    let caller = [ruser, logname].into_iter().find(|name| !name.is_empty());
    if caller.is_some() {
        event.actor = User { name: caller, uid: is_number(uid).then_some(uid) };
    }
    if let Some(src) = remote(rhost) {
        event.src = src;
    } else if !rhost.is_empty() {
        event.extra.push(("rhost", rhost));
    }
    for (key, value) in [("uid", uid), ("euid", euid), ("tty", tty), ("ruser", ruser), ("logname", logname)] {
        if !value.is_empty() {
            event.extra.push((key, value));
        }
    }
    true
}
