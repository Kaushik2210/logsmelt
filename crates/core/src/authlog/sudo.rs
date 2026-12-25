//! sudo's own log lines, from lib/eventlog/eventlog.c `new_logline`.
use crate::event::{Class, Event, Status, User};

const ACCOUNT_SWITCH: i64 = 7;
const SEPARATOR: &str = " ; ";

/// `USER : [REASON ; ]TTY=... ; PWD=... ; USER=... ; COMMAND=...`
pub fn parse<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let Some((caller, fields)) = message.trim_start().split_once(" : ") else {
        return false;
    };
    let Some((before, command)) = split_command(fields) else {
        return false;
    };
    let mut extra: Vec<(&'static str, &'a str)> = Vec::new();
    let mut target = None;
    let mut reason = None;
    let mut last = None;
    for part in before.split(SEPARATOR) {
        match known(part) {
            Some(("user", value)) if target.is_none() => target = Some(value),
            Some((key, value)) if key != "user" && !extra.iter().any(|(k, _)| *k == key) => extra.push((key, value)),
            // Text before the first field is why sudo refused.
            None if last.is_none() && target.is_none() && extra.is_empty() && reason.is_none() => reason = Some(part),
            // A repeated or unknown field: part of a directory name or variable.
            _ => last = Some(part),
        }
    }
    let Some(target) = target else {
        return false;
    };
    event.class = Class::Authentication;
    event.activity_id = ACCOUNT_SWITCH;
    event.switches_user = true;
    event.product = "sudo";
    event.service = Some("sudo");
    event.user = User::named(target);
    event.actor = User::named(caller);
    event.status_detail = reason;
    (event.code, event.status) = match reason {
        Some(_) => ("sudo_refused", Some(Status::Failure)),
        None => ("sudo_command", Some(Status::Success)),
    };
    event.extra.extend(extra);
    event.extra.push(("command", command));
    // The caller picks the directory name, variables and arguments, and sudo does
    // not escape the separator in them.
    event.warnings.ambiguous_fields =
        last.is_some() || command.split(SEPARATOR).any(|part| known(part).is_some() || part.starts_with("COMMAND="));
    true
}

fn split_command(fields: &str) -> Option<(&str, &str)> {
    fields.split_once(" ; COMMAND=")
}

fn known(part: &str) -> Option<(&'static str, &str)> {
    [
        ("HOST=", "sudo_host"),
        ("TTY=", "tty"),
        ("CHROOT=", "chroot"),
        ("PWD=", "cwd"),
        ("USER=", "user"),
        ("GROUP=", "group"),
        ("TSID=", "session_id"),
        ("ENV=", "environment"),
    ]
    .into_iter()
    .find_map(|(prefix, key)| Some((key, part.strip_prefix(prefix)?)))
}
