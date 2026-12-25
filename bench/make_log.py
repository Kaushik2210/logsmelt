"""Writes a synthetic auth.log. Same arguments, same bytes."""

import random
import sys
from pathlib import Path

USERS = ["root", "admin", "oracle", "alice", "bob", "git", "test", "ubuntu", "postgres", "x y"]


def lines(count: int, priority: bool):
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
        yield f"{'<38>' if priority else ''}Dec 24 {clock} web1 {program}: {message}\n"


if __name__ == "__main__":
    path, count, priority = Path(sys.argv[1]), int(sys.argv[2]), "--priority" in sys.argv
    with path.open("w", encoding="utf8", newline="\n") as file:
        file.writelines(lines(count, priority))
