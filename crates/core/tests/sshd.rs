//! sshd messages. Shapes come from openssh-portable V_10_6_P2: auth.c auth_log(),
//! getpwnamallow() and allowed_user(); packet.c sshpkt_vfatal(),
//! ssh_packet_read_poll_seqnr() and ssh_packet_disconnect(); sshd-session.c; sshd.c.
mod common;
use common::*;
use serde_json::{Value, json};

fn src(e: &Value) -> (Value, Value) {
    (e["src_endpoint"]["ip"].clone(), e["src_endpoint"]["port"].clone())
}

#[test]
fn accepted_password() {
    let e = sshd("Accepted password for alice from 203.0.113.9 port 4711 ssh2");
    assert_eq!(e["class_uid"], 3002);
    assert_eq!(e["category_uid"], 3);
    assert_eq!(e["activity_id"], 1);
    assert_eq!(e["type_uid"], 300_201);
    assert_eq!(e["status_id"], 1);
    assert_eq!(e["user"], json!({"name": "alice"}));
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)));
    assert_eq!(e["dst_endpoint"]["hostname"], "web1");
    assert_eq!(e["auth_protocol_id"], 99);
    assert_eq!(e["auth_protocol"], "SSH");
    assert_eq!(e["logon_type_id"], 3);
    assert_eq!(e["is_remote"], true);
    assert_eq!(e["service"]["name"], "sshd");
    assert_eq!(e["metadata"]["version"], "1.10.0");
    assert_eq!(e["metadata"]["product"]["name"], "OpenSSH");
    assert_eq!(e["metadata"]["event_code"], "ssh_accepted");
    assert_eq!(e["unmapped"]["auth_method"], "password");
}

#[test]
fn accepted_publickey_keeps_the_key() {
    let e = sshd("Accepted publickey for alice from 2001:db8::7 port 50000 ssh2: ED25519 SHA256:abc/def+123");
    assert_eq!(src(&e), (json!("2001:db8::7"), json!(50000)));
    assert_eq!(e["unmapped"]["key_type"], "ED25519");
    assert_eq!(e["unmapped"]["key_fingerprint"], "SHA256:abc/def+123");
}

#[test]
fn certificate_details_are_kept_in_full() {
    let e = sshd(
        "Accepted publickey for bob from 203.0.113.9 port 1 ssh2: RSA-CERT SHA256:aa ID bob@corp (serial 7) CA RSA SHA256:bb",
    );
    assert_eq!(e["unmapped"]["key_detail"], "ID bob@corp (serial 7) CA RSA SHA256:bb");
}

#[test]
fn failed_password_for_known_and_unknown_users() {
    let e = sshd("Failed password for root from 203.0.113.9 port 4711 ssh2");
    assert_eq!((&e["status_id"], &e["user"]["name"]), (&json!(2), &json!("root")));
    assert!(e["unmapped"].get("invalid_user").is_none());
    let e = sshd("Failed password for invalid user admin from 203.0.113.9 port 4711 ssh2");
    assert_eq!((&e["status_id"], &e["user"]["name"]), (&json!(2), &json!("admin")));
    assert_eq!(e["unmapped"]["invalid_user"], true);
}

#[test]
fn submethods_and_newer_process_names() {
    let e = event(
        "Dec 25 10:00:00 web1 sshd-session[9]: Accepted keyboard-interactive/pam for alice from 203.0.113.9 port 4711 ssh2",
    );
    assert_eq!(e["class_uid"], 3002);
    assert_eq!(e["unmapped"]["auth_method"], "keyboard-interactive/pam");
    assert_eq!(e["metadata"]["log_provider"], "sshd-session");
}

#[test]
fn partial_and_postponed_are_neither_success_nor_failure() {
    for (word, code) in [("Partial", "ssh_partial"), ("Postponed", "ssh_postponed")] {
        let e = sshd(&format!("{word} publickey for alice from 203.0.113.9 port 4711 ssh2 [preauth]"));
        assert_eq!(e["status_id"], 99);
        assert_eq!(e["status"], word);
        assert_eq!(e["metadata"]["event_code"], code);
        assert_eq!(e["unmapped"]["phase"], "preauth");
    }
}

#[test]
fn invalid_user_line() {
    let e = sshd("Invalid user admin from 203.0.113.9 port 4711");
    assert_eq!((&e["class_uid"], &e["status_id"]), (&json!(3002), &json!(2)));
    assert_eq!(e["metadata"]["event_code"], "ssh_invalid_user");
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)));
    // Older releases leave out the port.
    let e = sshd("Invalid user admin from 203.0.113.9");
    assert_eq!(src(&e), (json!("203.0.113.9"), Value::Null));
}

#[test]
fn empty_user_name_is_kept_as_empty() {
    let e = sshd("Invalid user  from 203.0.113.9 port 4711");
    assert_eq!(e["user"]["name"], "");
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
}

#[test]
fn not_allowed_and_too_many_attempts() {
    let e = sshd("User bob from 203.0.113.9 not allowed because not listed in AllowUsers");
    assert_eq!(e["user"]["name"], "bob");
    assert_eq!(e["status_detail"], "not listed in AllowUsers");
    let e = sshd(
        "error: maximum authentication attempts exceeded for invalid user x from 203.0.113.9 port 5 ssh2 [preauth]",
    );
    assert_eq!(e["metadata"]["event_code"], "ssh_max_attempts");
    assert_eq!((&e["user"]["name"], &e["status_id"]), (&json!("x"), &json!(2)));
    let e = sshd("error: PAM: Authentication failure for illegal user bob from host.example.com");
    assert_eq!(e["user"]["name"], "bob");
    assert_eq!(e["src_endpoint"]["hostname"], "host.example.com");
    assert_eq!(e["status_detail"], "Authentication failure");
}

#[test]
fn a_username_cannot_forge_the_source_address() {
    let e = sshd("Failed password for invalid user x from 10.0.0.1 port 22 ssh2 from 203.0.113.9 port 4711 ssh2");
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)));
    assert_eq!(e["user"]["name"], "x from 10.0.0.1 port 22 ssh2");
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["ambiguous_fields"]));

    let e = sshd("Invalid user root from 10.0.0.1 port 1 from 203.0.113.9 port 2");
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(2)));
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["ambiguous_fields"]));

    let e = sshd(
        "Accepted publickey for x from 10.0.0.1 port 22 ssh2: RSA SHA256:zz from 203.0.113.9 port 4711 ssh2: RSA SHA256:aa",
    );
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)));
    assert_eq!(e["unmapped"]["key_fingerprint"], "SHA256:aa");
}

#[test]
fn connection_messages_are_ssh_activity() {
    for (message, activity, code) in [
        ("Connection from 203.0.113.9 port 4711 on 192.0.2.1 port 22 rdomain \"\"", 1, "ssh_connection_open"),
        ("Connection closed by 203.0.113.9 port 4711 [preauth]", 2, "ssh_connection_closed"),
        ("Disconnected from 203.0.113.9 port 4711", 2, "ssh_disconnected"),
        ("Connection reset by 203.0.113.9 port 4711 [preauth]", 3, "ssh_connection_reset"),
        ("Connection from 203.0.113.9 port 4711 timed out", 4, "ssh_connection_timeout"),
        (
            "Unable to negotiate with 203.0.113.9 port 4711: no matching cipher found. Their offer: 3des-cbc [preauth]",
            4,
            "ssh_negotiation_failed",
        ),
        ("banner exchange: Connection from 203.0.113.9 port 4711: invalid format", 4, "ssh_banner_failed"),
        ("drop connection #10 from [203.0.113.9]:4711 on [192.0.2.1]:22 past MaxStartups", 5, "ssh_connection_dropped"),
        ("Received disconnect from 203.0.113.9 port 4711:11: Bye Bye [preauth]", 2, "ssh_received_disconnect"),
    ] {
        let e = sshd(message);
        assert_eq!(e["class_uid"], 4007, "{message}");
        assert_eq!(e["activity_id"], activity, "{message}");
        assert_eq!(e["metadata"]["event_code"], code, "{message}");
        assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)), "{message}");
    }
    let e = sshd("Connection from 203.0.113.9 port 4711 on 192.0.2.1 port 22");
    assert_eq!((&e["dst_endpoint"]["ip"], &e["dst_endpoint"]["port"]), (&json!("192.0.2.1"), &json!(22)));
}

#[test]
fn login_grace_timeout_in_both_wordings() {
    let e = sshd("Timeout before authentication for connection from 203.0.113.9 to 192.0.2.1, pid = 77");
    assert_eq!((&e["activity_id"], &e["src_endpoint"]["ip"]), (&json!(4), &json!("203.0.113.9")));
    let e = sshd("fatal: Timeout before authentication for 203.0.113.9 port 4711");
    assert_eq!(src(&e), (json!("203.0.113.9"), json!(4711)));
}

#[test]
fn received_disconnect_keeps_code_and_client_text() {
    let e = sshd("Received disconnect from 203.0.113.9 port 4711:11: from 1.2.3.4 port 1:1: x");
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["status_code"], "11");
    assert_eq!(e["status_detail"], "from 1.2.3.4 port 1:1: x");
}

#[test]
fn connection_preamble_names_the_user_and_its_state() {
    for (preamble, state) in
        [("invalid user x y", "invalid"), ("authenticating user x y", "authenticating"), ("user x y", "authenticated")]
    {
        let e = sshd(&format!("Connection closed by {preamble} 203.0.113.9 port 4711 [preauth]"));
        assert_eq!(e["actor"]["user"]["name"], "x y");
        assert_eq!(e["unmapped"]["user_state"], state);
        assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    }
}

#[test]
fn disconnecting_leaves_the_address_out_when_it_could_be_forged() {
    let e = sshd("Disconnecting invalid user bob 203.0.113.9 port 4711: Too many authentication failures [preauth]");
    assert_eq!(e["class_uid"], 4007);
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
    assert_eq!(e["status_detail"], "Too many authentication failures");
    // Both the user name and the new name in the reason are chosen by the client.
    let e = sshd(
        "Disconnecting invalid user a 203.0.113.9 port 4711: Change of username or service not allowed: (a,ssh-connection) -> (b 10.0.0.1 port 1: x,ssh-connection) [preauth]",
    );
    assert!(e.get("src_endpoint").is_none());
    assert_eq!(e["unmapped"]["parse_warnings"], json!(["ambiguous_fields"]));
}

#[test]
fn rsyslog_repeat_wrapper_becomes_a_count() {
    // rsyslog runtime/ratelimit.c: " message repeated %d times: [%.800s]"
    let e = sshd("message repeated 5 times: [ Failed password for root from 203.0.113.9 port 4711 ssh2]");
    assert_eq!(e["class_uid"], 3002);
    assert_eq!(e["count"], 5);
    assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
}

#[test]
fn near_misses_fall_back_to_a_base_event() {
    for message in [
        "Server listening on 0.0.0.0 port 22.",
        "Failed password for root from 999.0.0.1 port 4711 ssh2",
        "Failed password for root from 203.0.113.9 port 99999 ssh2",
        "Failed password for root",
        "Accepted",
        "Invalid user",
        "",
    ] {
        let e = sshd(message);
        assert_eq!(e["class_uid"], 0, "{message}");
        assert_eq!(e["message"], message);
    }
}
