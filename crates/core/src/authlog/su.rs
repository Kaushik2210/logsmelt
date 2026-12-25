//! su and runuser from util-linux, login-utils/su-common.c `log_syslog`.
use crate::event::{Class, Event, Status, User};

const ACCOUNT_SWITCH: i64 = 7;

/// `[FAILED SU ](to NEW) OLD on TTY`
pub fn parse<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let (failed, rest) = match message.strip_prefix("FAILED SU ").or_else(|| message.strip_prefix("FAILED RUNUSER ")) {
        Some(rest) => (true, rest),
        None => (false, message),
    };
    let found = || {
        let (target, rest) = rest.strip_prefix("(to ")?.split_once(") ")?;
        let (caller, tty) = rest.rsplit_once(" on ")?;
        Some((target, caller, tty))
    };
    let Some((target, caller, tty)) = found() else {
        return false;
    };
    event.class = Class::Authentication;
    event.activity_id = ACCOUNT_SWITCH;
    event.switches_user = true;
    event.product = "util-linux";
    event.service = event.program;
    event.user = User::named(target);
    event.actor = User::named(caller);
    (event.code, event.status) =
        if failed { ("su_failed", Some(Status::Failure)) } else { ("su_succeeded", Some(Status::Success)) };
    event.extra.push(("tty", tty));
    true
}
