//! login from util-linux, login-utils/login.c `log_syslog` and `loginpam_auth`.
use super::remote;
use crate::event::{Class, Endpoint, Event, Status, User};
use crate::scan::{is_ip, is_number};

const LOGON: i64 = 1;

struct Login<'a> {
    status: Status<'a>,
    user: User<'a>,
    src: Option<Endpoint<'a>>,
    reason: Option<&'a str>,
    extra: [Option<(&'static str, &'a str)>; 2],
}

/// Many applications have a part called `login`, so the name alone says little.
pub fn recognises(message: &str) -> bool {
    read(message).is_some()
}

pub fn parse<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let Some(login) = read(message) else {
        return false;
    };
    event.class = Class::Authentication;
    event.activity_id = LOGON;
    event.product = "util-linux";
    event.service = event.program;
    event.code = if login.reason.is_some() { "login_failed" } else { "login_succeeded" };
    event.status = Some(login.status);
    event.status_detail = login.reason;
    event.user_missing = login.user.name == Some(UNKNOWN);
    event.user = if event.user_missing { User::named("unknown") } else { login.user };
    event.src = login.src.unwrap_or_default();
    event.extra.extend(login.extra.into_iter().flatten());
    true
}

/// Written instead of a name that does not exist, as it may be a password.
const UNKNOWN: &str = "(unknown)";

fn read(message: &str) -> Option<Login<'_>> {
    succeeded(message).or_else(|| failed(message))
}

fn word(text: &str) -> Option<&str> {
    (!text.is_empty() && !text.contains(' ')).then_some(text)
}

/// `LOGIN ON TTY BY NAME[ FROM HOST]`, or `ROOT LOGIN ON TTY[ FROM HOST]` for uid 0
fn succeeded(message: &str) -> Option<Login<'_>> {
    let (rest, host) = match message.split_once(" FROM ") {
        Some((rest, host)) => (rest, Some(word(host)?)),
        None => (message, None),
    };
    let (tty, user) = if let Some(tty) = rest.strip_prefix("ROOT LOGIN ON ") {
        (tty, User { name: None, uid: Some("0") })
    } else {
        let (tty, name) = rest.strip_prefix("LOGIN ON ")?.split_once(" BY ")?;
        (tty, User::named(word(name)?))
    };
    let src = host.map(remote);
    // A host that is neither an address nor a valid name is still worth seeing.
    let odd = host.filter(|_| src == Some(None)).map(|host| ("login_from", host));
    Some(Login {
        status: Status::Success,
        user,
        src: src.flatten(),
        reason: None,
        extra: [Some(("tty", word(tty)?)), odd],
    })
}

/// `FAILED LOGIN N FROM PLACE FOR NAME, REASON` and the two that end the attempts:
/// `TOO MANY LOGIN TRIES (N) FROM ...` and `FAILED LOGIN SESSION FROM ...`
///
/// NAME is what somebody typed, so PLACE is split off first and REASON last.
fn failed(message: &str) -> Option<Login<'_>> {
    let (start, rest) = message.split_once(" FROM ")?;
    let attempts = if start == "FAILED LOGIN SESSION" {
        None
    } else {
        let number = start
            .strip_prefix("FAILED LOGIN ")
            .or_else(|| start.strip_prefix("TOO MANY LOGIN TRIES (")?.strip_suffix(')'))?;
        Some(("attempts", Some(number).filter(|number| is_number(number))?))
    };
    let (place, rest) = rest.split_once(" FOR ")?;
    let (name, reason) = rest.rsplit_once(", ")?;
    // The terminal stands here if there is no remote host. No terminal has a dot in its name.
    let host = word(place)?;
    let src = if is_ip(host) || host.contains('.') { remote(host) } else { None };
    let unclear = src.is_none().then_some(("login_from", host));
    Some(Login {
        status: Status::Failure,
        user: User::named(name),
        src,
        reason: Some(reason),
        extra: [attempts, unclear],
    })
}
