//! sshd messages, from the format strings in openssh-portable V_10_6_P2.
//!
//! The client chooses the user name, which may hold spaces and text such as
//! ` from 10.0.0.1 port 22 ssh2`. sshd always writes the real address after the
//! name, so these parsers look for it from the end of the message.
use super::remote;
use crate::event::{Class, Endpoint, Event, Status, User};
use crate::scan::{is_ip, is_number, last_split, port, token};

const LOGON: i64 = 1;
const OPEN: i64 = 1;
const CLOSE: i64 = 2;
const RESET: i64 = 3;
const FAIL: i64 = 4;
const REFUSE: i64 = 5;

pub fn parse<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let (message, phase) = if let Some(rest) = message.strip_suffix(" [preauth]") {
        (rest, Some("preauth"))
    } else if let Some(rest) = message.strip_suffix(" [postauth]") {
        (rest, Some("postauth"))
    } else {
        (message, None)
    };
    let message = message.strip_prefix("error: ").or_else(|| message.strip_prefix("fatal: ")).unwrap_or(message);

    let understood = attempt(message, event)
        || invalid_user(message, event)
        || not_allowed(message, event)
        || max_attempts(message, event)
        || pam_error(message, event)
        || connection(message, event)
        || disconnecting(message, event);
    if understood {
        event.product = "OpenSSH";
        if let Some(phase) = phase {
            event.extra.push(("phase", phase));
        }
    }
    understood
}

/// `203.0.113.9 port 4711`, and what follows it.
fn address(text: &str) -> Option<(Endpoint<'_>, &str)> {
    let (ip, rest) = token(text);
    let rest = rest.strip_prefix("port ")?;
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let (number, rest) = rest.split_at_checked(end)?;
    let ip = if is_ip(ip) {
        Some(ip)
    } else if ip == "UNKNOWN" {
        None // sshd writes this when the socket is already gone
    } else {
        return None;
    };
    Some((Endpoint { ip, hostname: None, port: Some(port(number)?) }, rest))
}

/// `address`, with nothing after it.
fn only_address(text: &str) -> Option<Endpoint<'_>> {
    address(text).and_then(|(endpoint, rest)| rest.is_empty().then_some(endpoint))
}

/// True if a client-chosen name contains something that reads like an address.
fn looks_forged(name: &str) -> bool {
    last_split(name, " ", |right| is_ip(token(right).0).then_some(())).is_some()
}

fn logon<'a>(event: &mut Event<'a>, code: &'static str, status: Status<'a>, user: &'a str, src: Endpoint<'a>) {
    event.class = Class::Authentication;
    event.activity_id = LOGON;
    event.code = code;
    event.status = Some(status);
    event.user = User::named(user);
    event.src = src;
    event.service = Some("sshd");
    event.over_ssh = true;
    event.warnings.ambiguous_fields = looks_forged(user);
}

fn activity<'a>(event: &mut Event<'a>, code: &'static str, activity: i64, src: Endpoint<'a>) {
    event.class = Class::SshActivity;
    event.activity_id = activity;
    event.code = code;
    event.src = src;
}

/// auth.c `auth_log`: `Accepted password for [invalid user ]NAME from IP port N ssh2[: KEY]`
fn attempt<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let (word, rest) = token(message);
        let (code, status) = match word {
            "Accepted" => ("ssh_accepted", Status::Success),
            "Failed" => ("ssh_failed", Status::Failure),
            "Partial" => ("ssh_partial", Status::Other(word)),
            "Postponed" => ("ssh_postponed", Status::Other(word)),
            _ => return None,
        };
        let (method, rest) = rest.split_once(" for ")?;
        if method.is_empty() || method.contains(' ') {
            return None;
        }
        let (user, (src, key)) = last_split(rest, " from ", |right| {
            let (src, rest) = address(right)?;
            let rest = rest.strip_prefix(" ssh2")?;
            if rest.is_empty() { Some((src, None)) } else { Some((src, Some(rest.strip_prefix(": ")?))) }
        })?;
        Some((code, status, method, user, src, key))
    };
    let Some((code, status, method, user, src, key)) = found() else {
        return false;
    };
    let known = user.strip_prefix("invalid user ");
    logon(event, code, status, known.unwrap_or(user), src);
    event.invalid_user = known.is_some();
    event.extra.push(("auth_method", method));
    if let Some(key) = key {
        // `ED25519 SHA256:... [certificate details]`
        let (kind, rest) = token(key);
        let (fingerprint, detail) = token(rest);
        if fingerprint.is_empty() {
            event.extra.push(("auth_info", key));
        } else {
            event.extra.push(("key_type", kind));
            event.extra.push(("key_fingerprint", fingerprint.trim_end_matches(',')));
            if !detail.is_empty() {
                event.extra.push(("key_detail", detail));
            }
        }
        // A certificate's key ID is free text as well.
        event.warnings.ambiguous_fields |= looks_forged(key);
    }
    true
}

/// auth.c `getpwnamallow`: `Invalid user NAME from IP port N`; older releases stop after IP.
fn invalid_user<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let Some(rest) = message.strip_prefix("Invalid user ") else {
        return false;
    };
    let source = |right: &'a str| {
        only_address(right).or_else(|| is_ip(right).then(|| Endpoint { ip: Some(right), ..Endpoint::default() }))
    };
    let Some((user, src)) =
        last_split(rest, " from ", source).or_else(|| rest.strip_prefix("from ").and_then(source).map(|src| ("", src)))
    else {
        return false;
    };
    logon(event, "ssh_invalid_user", Status::Failure, user, src);
    event.invalid_user = true;
    true
}

/// auth.c `allowed_user`: `User NAME from HOST not allowed because REASON`
fn not_allowed<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let rest = message.strip_prefix("User ")?;
        let (who, reason) = rest.rsplit_once(" not allowed because ")?;
        let (user, src) = last_split(who, " from ", remote)?;
        Some((user, src, reason))
    };
    let Some((user, src, reason)) = found() else {
        return false;
    };
    logon(event, "ssh_user_not_allowed", Status::Failure, user, src);
    event.status_detail = Some(reason);
    true
}

/// auth.c `auth_maxtries_exceeded`
fn max_attempts<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let rest = message.strip_prefix("maximum authentication attempts exceeded for ")?;
        last_split(rest, " from ", |right| only_address(right.strip_suffix(" ssh2")?))
    };
    let Some((user, src)) = found() else {
        return false;
    };
    let known = user.strip_prefix("invalid user ");
    logon(event, "ssh_max_attempts", Status::Failure, known.unwrap_or(user), src);
    event.invalid_user = known.is_some();
    event.status_detail = Some("maximum authentication attempts exceeded");
    true
}

/// auth-pam.c: `PAM: REASON for [illegal user ]NAME from HOST`
fn pam_error<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let (reason, rest) = message.strip_prefix("PAM: ")?.split_once(" for ")?;
        let (user, src) = last_split(rest, " from ", remote)?;
        Some((reason, user, src))
    };
    let Some((reason, user, src)) = found() else {
        return false;
    };
    let known = user.strip_prefix("illegal user ");
    logon(event, "ssh_pam_failure", Status::Failure, known.unwrap_or(user), src);
    event.invalid_user = known.is_some();
    event.status_detail = Some(reason);
    true
}

/// Messages about the connection itself. Unless noted, the address directly
/// follows fixed text, so nothing from the client comes before it.
fn connection<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let after = |prefix: &str| message.strip_prefix(prefix);

    // packet.c `sshpkt_vfatal`. These can name a user before the address.
    for (prefix, code, kind) in [
        ("Connection closed by ", "ssh_connection_closed", CLOSE),
        ("Connection reset by ", "ssh_connection_reset", RESET),
        ("Disconnected from ", "ssh_disconnected", CLOSE),
    ] {
        if let Some(rest) = after(prefix) {
            return named_peer(rest, event, code, kind);
        }
    }
    if let Some(rest) = after("Connection from ") {
        if let Some(rest) = rest.strip_suffix(" timed out") {
            return named_peer(rest, event, "ssh_connection_timeout", FAIL);
        }
        return opened(rest, event);
    }
    if let Some((src, rest)) = after("Received disconnect from ").and_then(address) {
        // packet.c: `...port N:CODE: TEXT`; TEXT comes from the client.
        let Some((code, text)) = rest.strip_prefix(':').and_then(|r| r.split_once(':')) else {
            return false;
        };
        if !is_number(code) {
            return false;
        }
        activity(event, "ssh_received_disconnect", CLOSE, src);
        event.status_code = Some(code);
        event.status_detail = Some(text.strip_prefix(' ').unwrap_or(text));
        return true;
    }
    for (prefix, code) in [
        ("Unable to negotiate with ", "ssh_negotiation_failed"),
        ("banner exchange: Connection from ", "ssh_banner_failed"),
    ] {
        if let Some((src, detail)) =
            after(prefix).and_then(address).and_then(|(src, rest)| Some((src, rest.strip_prefix(": ")?)))
        {
            activity(event, code, FAIL, src);
            event.status_detail = Some(detail);
            return true;
        }
    }
    if let Some(rest) = after("Timeout before authentication for ") {
        return grace_timeout(rest, event);
    }
    if let Some(src) = after("Did not receive identification string from ")
        .and_then(|rest| only_address(rest).or_else(|| remote(rest)))
    {
        activity(event, "ssh_no_identification", FAIL, src);
        return true;
    }
    after("drop connection #").is_some_and(|rest| dropped(rest, event))
}

/// `[invalid user NAME |authenticating user NAME |user NAME ]IP port N`
fn named_peer<'a>(text: &'a str, event: &mut Event<'a>, code: &'static str, kind: i64) -> bool {
    if let Some(src) = only_address(text) {
        activity(event, code, kind, src);
        return true;
    }
    let Some((state, rest)) = preamble(text) else {
        return false;
    };
    let Some((user, src)) = last_split(rest, " ", only_address) else {
        return false;
    };
    activity(event, code, kind, src);
    event.actor = User::named(user);
    event.extra.push(("user_state", state));
    event.warnings.ambiguous_fields = looks_forged(user);
    true
}

/// auth2.c sets one of these before the address once a user is known.
fn preamble(text: &str) -> Option<(&'static str, &str)> {
    [("invalid user ", "invalid"), ("authenticating user ", "authenticating"), ("user ", "authenticated")]
        .into_iter()
        .find_map(|(prefix, state)| Some((state, text.strip_prefix(prefix)?)))
}

/// sshd-session.c: `IP port N on IP port N[ rdomain "NAME"]`
fn opened<'a>(text: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        let (src, rest) = address(text)?;
        let (dst, rest) = address(rest.strip_prefix(" on ")?)?;
        Some((src, dst, rest))
    };
    let Some((src, dst, rest)) = found() else {
        return false;
    };
    activity(event, "ssh_connection_open", OPEN, src);
    event.dst = dst;
    if let Some(domain) = rest.strip_prefix(" rdomain ") {
        event.extra.push(("routing_domain", domain.trim_matches('"')));
    }
    true
}

/// sshd.c: `connection from IP[ to IP], pid = N`; older releases: `IP port N`
fn grace_timeout<'a>(text: &'a str, event: &mut Event<'a>) -> bool {
    let found = || {
        if let Some(src) = only_address(text) {
            return Some((src, Endpoint::default()));
        }
        let (peers, _pid) = text.strip_prefix("connection from ")?.split_once(", pid = ")?;
        let (src, dst) = match peers.split_once(" to ") {
            Some((src, dst)) => (src, remote(dst)?),
            None => (peers, Endpoint::default()),
        };
        Some((remote(src)?, dst))
    };
    let Some((src, dst)) = found() else {
        return false;
    };
    activity(event, "ssh_login_grace_timeout", FAIL, src);
    event.dst = dst;
    true
}

/// sshd.c: `N from [IP]:PORT on [IP]:PORT REASON`
fn dropped<'a>(text: &'a str, event: &mut Event<'a>) -> bool {
    fn bracketed(text: &str) -> Option<(Endpoint<'_>, &str)> {
        let (ip, rest) = text.strip_prefix('[')?.split_once("]:")?;
        let (number, rest) = token(rest);
        let endpoint = Endpoint { ip: Some(is_ip(ip).then_some(ip)?), hostname: None, port: Some(port(number)?) };
        Some((endpoint, rest))
    }
    let found = || {
        let (number, rest) = text.split_once(" from ")?;
        let (src, rest) = bracketed(rest)?;
        let (dst, reason) = bracketed(rest.strip_prefix("on ")?)?;
        is_number(number).then_some((src, dst, reason))
    };
    let Some((src, dst, reason)) = found() else {
        return false;
    };
    activity(event, "ssh_connection_dropped", REFUSE, src);
    event.dst = dst;
    event.status_detail = Some(reason);
    true
}

/// packet.c `ssh_packet_disconnect`: `Disconnecting [user ...]IP port N: REASON`.
/// The client controls the name before the address and, in "Change of username",
/// text after it. If more than one address fits, none is reported.
fn disconnecting<'a>(message: &'a str, event: &mut Event<'a>) -> bool {
    let Some(rest) = message.strip_prefix("Disconnecting ") else {
        return false;
    };
    let with_reason = |text: &'a str| {
        let (src, rest) = address(text)?;
        Some((src, rest.strip_prefix(": ")?))
    };
    if let Some((src, reason)) = with_reason(rest) {
        activity(event, "ssh_disconnecting", CLOSE, src);
        event.status_detail = Some(reason);
        return true;
    }
    let Some((state, rest)) = preamble(rest) else {
        return false;
    };
    let Some((user, (src, reason))) = last_split(rest, " ", with_reason) else {
        return false;
    };
    if last_split(user, " ", |text| address(text).map(|_| ())).is_some() || address(user).is_some() {
        activity(event, "ssh_disconnecting", CLOSE, Endpoint::default());
        event.warnings.ambiguous_fields = true;
    } else {
        activity(event, "ssh_disconnecting", CLOSE, src);
        event.actor = User::named(user);
        event.status_detail = Some(reason);
        event.warnings.ambiguous_fields = looks_forged(user);
    }
    event.extra.push(("user_state", state));
    true
}
