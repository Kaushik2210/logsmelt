"""Writes a synthetic log. Same arguments, same bytes.

python bench/make_log.py PATH COUNT [authlog|syslog3164|syslog5424]
"""

import random
import sys
from pathlib import Path

USERS = ["root", "admin", "oracle", "alice", "bob", "git", "test", "ubuntu", "postgres", "x y"]


def authlog(count: int):
    rng = random.Random(7)
    for i in range(count):
        ip = f"{rng.choice(['203.0.113', '198.51.100', '192.0.2'])}.{rng.randrange(1, 255)}"
        user, port, pid = rng.choice(USERS), rng.randrange(1024, 65536), rng.randrange(300, 99999)
        kinds = [
            (35, f"sshd[{pid}]", f"Failed password for invalid user {user} from {ip} port {port} ssh2"),
            (15, f"sshd[{pid}]", f"Failed password for root from {ip} port {port} ssh2"),
            (15, f"sshd[{pid}]", f"Invalid user {user} from {ip} port {port}"),
            (10, f"sshd[{pid}]", f"Connection closed by invalid user {user} {ip} port {port} [preauth]"),
            (5, f"sshd[{pid}]", f"Received disconnect from {ip} port {port}:11: Bye Bye [preauth]"),
            (5, f"sshd[{pid}]", f"Accepted publickey for alice from {ip} port {port} ssh2: ED25519 SHA256:{'k' * 43}"),
            (5, f"sshd[{pid}]", "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)"),
            (5, "sudo", f"   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id {i}"),
            (5, f"systemd-logind[{pid}]", f"New session {i} of user alice."),
        ]
        _, program, message = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        yield f"<38>Dec 24 {clock} web1 {program}: {message}\n"


def syslog(count: int, new: bool):
    """General messages, a tenth of them from sshd. In the newer format half carry
    structured data, as from a firewall and rsyslog."""
    rng = random.Random(7)
    for i in range(count):
        ip, port, pid = f"203.0.113.{rng.randrange(1, 255)}", rng.randrange(1024, 65536), rng.randrange(300, 99999)
        rule = f'[fw@32473 rule="{i % 90}" src="{ip}" sport="{port}" dst="192.0.2.10" dport="22" action="block"]'
        quality = '[timeQuality tzKnown="1" isSynced="1" syncAccuracy="60000000"]'
        kinds = [
            (30, 134, "filterd", pid, "BLOCK", rule, f"in:ether1 proto TCP {ip}:{port}->192.0.2.10:22"),
            (20, 30, "systemd", 1, "-", quality, f"Started session-{i}.scope - Session {i} of User alice."),
            (20, 6, "kernel", "-", "-", "-", f"[{i}.678901] usb 1-1: new high-speed USB device number {i % 120}"),
            (20, 22, "postfix/smtpd", pid, "-", "-", f"connect from unknown[{ip}]"),
            (10, 38, "sshd", pid, "-", "-", f"Failed password for root from {ip} port {port} ssh2"),
        ]
        _, priority, program, pid, kind, data, message = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        if new:
            stamp = f"2026-12-24T{clock}.{i % 1_000_000:06}+00:00"
            yield f"<{priority}>1 {stamp} web1 {program} {pid} {kind} {data} {message}\n"
        else:
            tag = program if pid == "-" else f"{program}[{pid}]"
            yield f"<{priority}>Dec 24 {clock} web1 {tag}: {message}\n"


FORMATS = {
    "authlog": authlog,
    "syslog3164": lambda count: syslog(count, new=False),
    "syslog5424": lambda count: syslog(count, new=True),
}


if __name__ == "__main__":
    path, count, name = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    with path.open("w", encoding="utf8", newline="\n") as file:
        file.writelines(FORMATS[name](count))
