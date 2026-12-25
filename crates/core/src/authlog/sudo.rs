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
    let mut unexpected = false;
    for (index, part) in before.split(SEPARATOR).enumerate() {
        match known(part) {
            Some(("user", value)) if target.is_none() => target = Some(value),
            Some((key, value)) if key != "user" && !extra.iter().any(|(k, _)| *k == key) => extra.push((key, value)),
            // Text before the first field is why sudo refused.
            None if index == 0 => reason = Some(part),
            _ => unexpected = true,
        }
    }
    let Some(target) = target else {
        return false;
    };
    // The caller picks the directory name, variables and arguments, and sudo does
    // not escape the separator in them. With a second set of fields there is no
    // telling which one sudo wrote, so neither is reported as fact.
    let ambiguous =
        unexpected || command.split(SEPARATOR).any(|part| known(part).is_some() || part.starts_with("COMMAND="));
    event.class = Class::Authentication;
    event.activity_id = ACCOUNT_SWITCH;
    event.switches_user = true;
    event.product = "sudo";
    event.service = Some("sudo");
    event.actor = User::named(caller);
    event.status_detail = reason;
    (event.code, event.status) = match reason {
        Some(_) => ("sudo_refused", Some(Status::Failure)),
        None => ("sudo_command", Some(Status::Success)),
    };
    if ambiguous {
        let certain = reason.and_then(|reason| fields.strip_prefix(reason)?.strip_prefix(SEPARATOR));
        event.user = User::named("unknown");
        event.user_missing = true;
        event.warnings.ambiguous_fields = true;
        event.extra.push(("sudo_fields", certain.unwrap_or(fields)));
    } else {
        event.user = User::named(target);
        event.extra.extend(extra);
        event.extra.push(("command", command));
    }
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
