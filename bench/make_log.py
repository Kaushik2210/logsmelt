"""Writes a synthetic log. Same arguments, same bytes.

python bench/make_log.py PATH COUNT [authlog|syslog3164|syslog5424|combined|cef|leef|cloudtrail]
"""

import json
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


AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "curl/8.9.1",
    "-",
]


def combined(count: int):
    """A small shop: pages, images, an API and one request in ten from a scanner."""
    rng = random.Random(7)
    for i in range(count):
        ip = f"203.0.113.{rng.randrange(1, 255)}"
        kinds = [
            (40, "-", f"GET /assets/img/{i % 900}.webp HTTP/2.0", 200, "https://shop.example/"),
            (25, "-", f"GET /products?category={i % 40}&page={i % 9} HTTP/2.0", 200, "https://shop.example/"),
            (15, "-", "POST /api/cart HTTP/1.1", 201, "https://shop.example/cart"),
            (10, "alice", f"GET /admin/orders/{i} HTTP/1.1", 304, "-"),
            (6, "-", "GET /wp-login.php HTTP/1.1", 404, "-"),
            (2, "-", r"GET /?q=%27%20OR\x221\x22=\x221 HTTP/1.1", 400, "-"),
            (2, "-", r"\x16\x03\x01\x02\x00\x01\x00", 400, "-"),
        ]
        _, user, request, status, referrer = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        yield (
            f'{ip} - {user} [24/Dec/2026:{clock} +0000] "{request}" {status} {rng.randrange(90000)} '
            f'"{referrer}" "{rng.choice(AGENTS)}"\n'
        )


def cef(count: int):
    """A firewall that sends its events over syslog, with some logins and alerts."""
    rng = random.Random(7)
    for i in range(count):
        ip, port = f"203.0.113.{rng.randrange(1, 255)}", rng.randrange(1024, 65536)
        ends = f"src={ip} spt={port} dst=192.0.2.10"
        rule = f"cs1Label=Rule Name cs1=edge policy {i % 90}"
        url = f"request=https://shop.example/p?id\\={i % 999}"
        kinds = [
            (50, 100, "Connection denied", 5, f"{ends} dpt=22 proto=TCP act=deny deviceDirection=0 {rule}"),
            (30, 101, "Connection allowed", 1, f"{ends} dpt=443 proto=TCP app=HTTPS act=allow in=512 out=9000 {rule}"),
            (10, 200, "Admin login", 3, f"suser=CORP\\\\alice src={ip} outcome=success msg=Login to the console"),
            (10, 300, "Malware site blocked", 8, f"{ends} dpt=443 act=blocked {url} cat=malware"),
        ]
        _, code, name, severity, extension = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        yield (
            f"<134>Dec 24 {clock} fw1 CEF:0|Acme|Edge Firewall|7.2|{code}|{name}|{severity}|"
            f"rt={1798070400000 + i * 100} dvchost=fw1 externalId={i} {extension}\n"
        )


def leef(count: int):
    """The same firewall, sending LEEF 1.0."""
    rng = random.Random(7)
    for i in range(count):
        ip, port = f"203.0.113.{rng.randrange(1, 255)}", rng.randrange(1024, 65536)
        ends = f"src={ip}\tsrcPort={port}\tdst=192.0.2.10"
        rule = f"policy=edge policy {i % 90}"
        url = f"url=https://shop.example/p?id={i % 999}"
        kinds = [
            (50, "Connection denied", f"sev=5\t{ends}\tdstPort=22\tproto=TCP\tcat=deny\t{rule}"),
            (30, "Connection allowed", f"sev=1\t{ends}\tdstPort=443\tproto=TCP\tsrcBytes=512\tdstBytes=9000\t{rule}"),
            (10, "Admin login", f"sev=3\tusrName=CORP\\alice\tsrc={ip}\tcat=success\tmsg=Login to the console"),
            (10, "Malware site blocked", f"sev=8\t{ends}\tdstPort=443\t{url}\tcat=malware"),
        ]
        _, event_id, attributes = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        yield (
            f"<134>Dec 24 {clock} fw1 LEEF:1.0|Acme|Edge Firewall|7.2|{event_id}|"
            f"devTime={1798070400000 + i * 100}\trecord={i}\t{attributes}\n"
        )


def cloudtrail(count: int):
    """An account where a deployment role does most of the work, as one file."""
    rng = random.Random(7)
    account = "111122223333"
    alice = {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLEALICE",
        "arn": f"arn:aws:iam::{account}:user/alice",
        "accountId": account,
        "accessKeyId": "AKIAEXAMPLEALICE",
        "userName": "alice",
    }
    role = {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLE:deploy",
        "arn": f"arn:aws:sts::{account}:assumed-role/Deploy/deploy",
        "accountId": account,
        "accessKeyId": "ASIAEXAMPLE",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROAEXAMPLE",
                "arn": f"arn:aws:iam::{account}:role/Deploy",
                "accountId": account,
                "userName": "Deploy",
            },
            "attributes": {"creationDate": "2026-12-24T00:00:00Z", "mfaAuthenticated": "false"},
        },
    }
    tls = {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": "aws.example"}
    yield '{"Records":['
    for i in range(count):
        object_name = {"bucketName": f"data-{i % 40}", "key": f"2026/{i}.parquet"}
        filters = {"filterSet": {"items": [{"name": "tag:env", "valueSet": {"items": [{"value": "prod"}]}}]}}
        policy = {"userName": f"user{i % 50}", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
        login = {"LoginTo": "https://console.aws.amazon.com/console/home", "MobileVersion": "No", "MFAUsed": "Yes"}
        kinds = [
            (40, role, "s3", "GetObject", object_name, None, {"bytesTransferredOut": i, "SignatureVersion": "SigV4"}),
            (30, role, "ec2", "DescribeInstances", {"instancesSet": {}, **filters}, None, None),
            (15, role, "s3", "PutObject", object_name, {"x-amz-server-side-encryption": "AES256"}, None),
            (10, alice, "iam", "AttachUserPolicy", policy, None, None),
            (5, alice, "signin", "ConsoleLogin", None, {"ConsoleLogin": "Success"}, login),
        ]  # fmt: skip
        _, identity, service, name, request, response, extra = rng.choices(kinds, [weight for weight, *_ in kinds])[0]
        seconds = i // 10
        clock = f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        record = {
            "eventVersion": "1.11",
            "userIdentity": identity,
            "eventTime": f"2026-12-24T{clock}Z",
            "eventSource": f"{service}.amazonaws.com",
            "eventName": name,
            "awsRegion": "eu-west-1",
            "sourceIPAddress": f"203.0.113.{rng.randrange(1, 255)}",
            "userAgent": "[aws-cli/2.30.1 md/awscrt#0.27 ua/2.1 os/linux#6.8 md/arch#x86_64 lang/python#3.13]",
            "requestParameters": request,
            "responseElements": response,
            "requestID": f"{rng.getrandbits(64):016X}",
            "eventID": f"{rng.getrandbits(32):08x}-0000-4000-8000-{i:012x}",
            "readOnly": name.startswith(("Get", "Describe")),
            "eventType": "AwsConsoleSignIn" if service == "signin" else "AwsApiCall",
            "managementEvent": service != "s3",
            "recipientAccountId": account,
            "eventCategory": "Data" if service == "s3" else "Management",
            "tlsDetails": tls,
        }
        if extra:
            record["additionalEventData"] = extra
        yield ("," if i else "") + json.dumps(record, separators=(",", ":"))
    yield "]}"


FORMATS = {
    "authlog": authlog,
    "syslog3164": lambda count: syslog(count, new=False),
    "syslog5424": lambda count: syslog(count, new=True),
    "combined": combined,
    "cef": cef,
    "leef": leef,
    "cloudtrail": cloudtrail,
}


if __name__ == "__main__":
    path, count, name = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    with path.open("w", encoding="utf8", newline="\n") as file:
        file.writelines(FORMATS[name](count))
