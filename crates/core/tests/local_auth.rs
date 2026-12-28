//! PAM, sudo and su messages.
//!
//! Shapes: linux-pam modules/pam_unix (pam_unix_sess.c, support.c); sudo
//! lib/eventlog/eventlog.c new_logline(); util-linux login-utils/su-common.c
//! log_syslog().
mod common;
use common::*;
use serde_json::json;

#[test]
fn pam_session_opened_and_closed() {
    let e = process("sshd[7]", "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)");
    assert_eq!((&e["class_uid"], &e["activity_id"], &e["status_id"]), (&json!(3002), &json!(1), &json!(1)));
    assert_eq!(e["user"], json!({"name": "alice", "uid": "1000"}));
    assert_eq!(e["actor"]["user"], json!({"uid": "0"}));
    assert_eq!(e["service"]["name"], "sshd");
    assert_eq!(e["metadata"]["product"]["name"], "Linux-PAM");
    assert_eq!(e["metadata"]["event_code"], "pam_session_opened");
    assert_eq!(e["unmapped"]["pam_module"], "pam_unix");
    assert!(e.get("auth_protocol").is_none());

    // Before Linux-PAM 1.4 there was no uid after the user name.
    let e = process("CRON[7]", "pam_unix(cron:session): session opened for user root by (uid=0)");
    assert_eq!(e["user"], json!({"name": "root"}));

    let e = process("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)");
    assert_eq!(e["actor"]["user"], json!({"name": "alice", "uid": "1000"}));

    let e = process("su", "pam_unix(su-l:session): session closed for user root");
    assert_eq!((&e["activity_id"], &e["user"]["name"]), (&json!(2), &json!("root")));
    assert_eq!(e["service"]["name"], "su-l");
}

#[test]
fn pam_authentication_failure() {
    let e = process(
        "sshd[7]",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
    );
    assert_eq!((&e["class_uid"], &e["status_id"]), (&json!(3002), &json!(2)));
    assert_eq!(e["user"]["name"], "root");
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["unmapped"]["tty"], "ssh");
    assert_eq!(e["unmapped"]["euid"], "0");
    assert_eq!(e["status_detail"], "authentication failure");

    let e = process(
        "su",
        "pam_unix(su:auth): authentication failure; logname=alice uid=1000 euid=0 tty=pts/0 ruser=alice rhost=  user=root",
    );
    assert_eq!(e["actor"]["user"], json!({"name": "alice", "uid": "1000"}));
    assert!(e.get("src_endpoint").is_none());
}

#[test]
fn pam_failure_without_a_user_has_nobody_to_name() {
    // OCSF Authentication needs a user, and pam_unix leaves it out when unknown.
    let e = process(
        "sshd[7]",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9 ",
    );
    assert_eq!(e["class_uid"], 3002);
    assert_eq!(e["user"]["name"], "unknown");
    assert_eq!(e["unmapped"]["user_missing"], true);
}

#[test]
fn pam_summary_of_more_failures() {
    let e = process(
        "sshd[7]",
        "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
    );
    assert_eq!(e["metadata"]["event_code"], "pam_more_failures");
    assert_eq!(e["count"], 2);
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
}

#[test]
fn a_username_cannot_forge_the_pam_remote_host() {
    let e = process(
        "sshd[7]",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=x rhost=10.0.0.1  user=root",
    );
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["user"]["name"], "x rhost=10.0.0.1  user=root");
}

#[test]
fn other_pam_messages_stay_base_events() {
    let e = process("sshd[7]", "pam_unix(sshd:auth): check pass; user unknown");
    assert_eq!(e["class_uid"], 0);
}

#[test]
fn sudo_command() {
    let e = process("sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update");
    assert_eq!((&e["class_uid"], &e["activity_id"], &e["type_uid"]), (&json!(3002), &json!(7), &json!(300_207)));
    assert_eq!(e["account_switch_type_id"], 1);
    assert_eq!(e["status_id"], 1);
    assert_eq!(e["user"]["name"], "root");
    assert_eq!(e["actor"]["user"]["name"], "alice");
    assert_eq!(e["service"]["name"], "sudo");
    assert_eq!(e["unmapped"]["command"], "/usr/bin/apt update");
    assert_eq!(e["unmapped"]["cwd"], "/home/alice");
    assert_eq!(e["unmapped"]["tty"], "pts/0");
}

#[test]
fn sudo_refusals_are_failures_with_the_reason() {
    for (reason, code) in [
        ("3 incorrect password attempts", "sudo_refused"),
        ("user NOT in sudoers", "sudo_refused"),
        ("command not allowed", "sudo_refused"),
    ] {
        let e = process("sudo", &format!("alice : {reason} ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"));
        assert_eq!(e["status_id"], 2, "{reason}");
        assert_eq!(e["status_detail"], reason);
        assert_eq!(e["metadata"]["event_code"], code);
    }
}

#[test]
fn sudo_keeps_every_optional_field() {
    let e = process(
        "sudo",
        "alice : HOST=db1 ; TTY=pts/0 ; CHROOT=/jail ; PWD=/ ; USER=bob ; GROUP=adm ; TSID=000001 ; ENV=A=1 B=2 ; COMMAND=/bin/ls",
    );
    let u = &e["unmapped"];
    assert_eq!(
        (&u["sudo_host"], &u["chroot"], &u["group"], &u["session_id"], &u["environment"]),
        (&json!("db1"), &json!("/jail"), &json!("adm"), &json!("000001"), &json!("A=1 B=2"))
    );
}

#[test]
fn sudo_fields_that_could_be_forged_are_not_reported_as_fact() {
    // mkdir '/tmp/x ; USER=nobody ; COMMAND=/bin/true', cd there, sudo id: a root
    // command that a simple reader would report as run by nobody.
    let fields = "TTY=pts/0 ; PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/true ; USER=root ; COMMAND=/usr/bin/id";
    let e = process("sudo", &format!("alice : {fields}"));
    assert_eq!(e["class_uid"], 3002);
    assert_eq!(e["user"]["name"], "unknown");
    assert_eq!(e["unmapped"]["user_missing"], true);
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["ambiguous_fields"]));
    assert_eq!(e["unmapped"]["sudo_fields"], fields);
    assert!(e["unmapped"].get("command").is_none());
    // sudo writes the caller and the reason first, so those are still certain.
    assert_eq!(e["actor"]["user"]["name"], "alice");
    let e = process("sudo", &format!("alice : command not allowed ; {fields}"));
    assert_eq!((&e["status_id"], &e["status_detail"]), (&json!(2), &json!("command not allowed")));
}

#[test]
fn other_sudo_messages_stay_base_events() {
    for message in ["unable to resolve host web1", "alice : (command continued) --flag", "alice : TTY=pts/0 ; PWD=/"] {
        assert_eq!(process("sudo", message)["class_uid"], 0, "{message}");
    }
}

#[test]
fn su_from_util_linux() {
    let e = process("su[9]", "(to root) alice on pts/0");
    assert_eq!((&e["activity_id"], &e["status_id"]), (&json!(7), &json!(1)));
    assert_eq!((&e["user"]["name"], &e["actor"]["user"]["name"]), (&json!("root"), &json!("alice")));
    assert_eq!(e["unmapped"]["tty"], "pts/0");
    let e = process("su[9]", "FAILED SU (to root) alice on pts/0");
    assert_eq!((&e["status_id"], &e["metadata"]["event_code"]), (&json!(2), &json!("su_failed")));
    let e = process("runuser[9]", "(to www-data) root on none");
    assert_eq!(e["service"]["name"], "runuser");
}

// util-linux login-utils/login.c, log_syslog() and loginpam_auth().

#[test]
fn login_on_a_terminal() {
    let e = process("login[7]", "LOGIN ON tty1 BY alice");
    assert_eq!((&e["class_uid"], &e["activity_id"], &e["status_id"]), (&json!(3002), &json!(1), &json!(1)));
    assert_eq!(e["user"], json!({"name": "alice"}));
    assert_eq!((&e["service"]["name"], &e["metadata"]["event_code"]), (&json!("login"), &json!("login_succeeded")));
    assert_eq!(e["metadata"]["product"]["name"], "util-linux");
    assert_eq!(e["unmapped"]["tty"], "tty1");
    assert!(e.get("src_endpoint").is_none());

    let e = process("login[7]", "LOGIN ON pts/0 BY alice FROM host.example");
    assert_eq!((&e["user"]["name"], &e["src_endpoint"]["hostname"]), (&json!("alice"), &json!("host.example")));
}

#[test]
fn root_login_is_known_by_its_uid() {
    // The line is written for uid 0, whatever that account is called.
    let e = process("login[7]", "ROOT LOGIN ON tty1");
    assert_eq!((&e["class_uid"], &e["user"]), (&json!(3002), &json!({"uid": "0"})));
    assert_eq!(e["unmapped"]["tty"], "tty1");
    let e = process("login[7]", "ROOT LOGIN ON pts/0 FROM 203.0.113.9");
    assert_eq!((&e["user"]["uid"], &e["src_endpoint"]["ip"]), (&json!("0"), &json!("203.0.113.9")));
}

#[test]
fn failed_logins_keep_the_reason() {
    for (message, attempts) in [
        ("FAILED LOGIN 2 FROM 203.0.113.9 FOR alice, Authentication failure", Some("2")),
        ("TOO MANY LOGIN TRIES (3) FROM 203.0.113.9 FOR alice, Authentication failure", Some("3")),
        ("FAILED LOGIN SESSION FROM 203.0.113.9 FOR alice, Authentication failure", None),
    ] {
        let e = process("login[7]", message);
        assert_eq!((&e["class_uid"], &e["status_id"]), (&json!(3002), &json!(2)), "{message}");
        assert_eq!((&e["user"]["name"], &e["src_endpoint"]["ip"]), (&json!("alice"), &json!("203.0.113.9")));
        assert_eq!(
            (&e["status_detail"], &e["metadata"]["event_code"]),
            (&json!("Authentication failure"), &json!("login_failed"))
        );
        assert_eq!(e["unmapped"].get("attempts").and_then(|v| v.as_str()), attempts, "{message}");
    }
}

#[test]
fn a_failed_login_does_not_say_whether_it_names_a_host_or_a_terminal() {
    // login writes the terminal in the same place when there is no remote host.
    let e = process(
        "login[7]",
        "FAILED LOGIN 1 FROM tty1 FOR (unknown), User not known to the underlying authentication module",
    );
    assert!(e.get("src_endpoint").is_none());
    assert_eq!(e["unmapped"]["login_from"], "tty1");
    assert_eq!((&e["user"]["name"], &e["unmapped"]["user_missing"]), (&json!("unknown"), &json!(true)));
}

#[test]
fn a_name_typed_at_login_cannot_change_the_other_fields() {
    let e = process(
        "login[7]",
        "FAILED LOGIN 1 FROM 203.0.113.9 FOR root FROM 198.51.100.1 FOR bob, ok, Authentication failure",
    );
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["user"]["name"], "root FROM 198.51.100.1 FOR bob, ok");
}

#[test]
fn other_login_messages_stay_base_events() {
    for message in [
        // Written as well as the LOGIN line, so it would count the logon twice.
        "DIALUP AT ttyS0 BY alice",
        "LOGIN ON tty1",
        "LOGIN ON tty1 BY alice smith",
        "ROOT LOGIN ON ",
        "ROOT LOGIN ON tty1 and more",
        "FAILED LOGIN x FROM tty1 FOR alice, Authentication failure",
        "FAILED LOGIN 1 FROM tty1 FOR alice",
    ] {
        let line = format!("2026-12-25T10:00:00+00:00 web1 login[7]: {message}");
        assert_eq!(event_with(line.as_bytes(), &authlog())["class_uid"], 0, "{message}");
    }
    let line = "2026-12-25T10:00:00+00:00 web1 app: ROOT LOGIN ON tty1";
    assert_eq!(event_with(line.as_bytes(), &authlog())["class_uid"], 0);
}
