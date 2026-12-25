"""Properties that must hold for any input."""

import base64
import gzip
import json
import tempfile
from pathlib import Path

import logsmelt as ls
from hypothesis import example, given, settings
from hypothesis import strategies as st

HEADERS = [
    "Dec 25 10:00:00 web1 ",
    "2026-12-25T10:00:00Z web1 ",
    "<38>Dec  5 10:00:00 web1 ",
    "Dec 25 10:00:00 ",
    "",
]
PROGRAMS = ["sshd[1]: ", "sudo: ", "su[1]: ", "CRON[2]: ", "kernel: ", ""]
PIECES = [
    "Failed password for ", "Accepted publickey for ", "invalid user ", "Invalid user ", " from ", "203.0.113.9",
    " port ", "4711", " ssh2", ": ", " [preauth]", "Connection closed by ", "Disconnecting ", "pam_unix(sshd:auth): ",
    "authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=", " user=", "session opened for user ", " by ",
    "(uid=0)", " : ", "TTY=pts/0 ; ", "PWD=/ ; ", "USER=root ; ", "COMMAND=/bin/ls", "message repeated 2 times: [", "]",
]  # fmt: skip
messages = st.lists(st.sampled_from(PIECES) | st.text(max_size=8), max_size=12).map("".join)
log_text = st.builds(lambda h, p, m: h + p + m, st.sampled_from(HEADERS), st.sampled_from(PROGRAMS), messages)
one_line = log_text.map(lambda text: text.replace("\n", " ").rstrip("\r"))
any_line = one_line.map(lambda text: text.encode("utf-8", "surrogatepass")) | st.binary(max_size=200).map(
    lambda data: data.replace(b"\n", b"").rstrip(b"\r")
)


@given(st.text() | st.binary() | log_text, st.sampled_from(["auto", "authlog"]))
def test_parse_never_raises_and_returns_an_event_or_an_error(line, format):
    event = ls.parse(line, format=format)
    assert event.ok == (event.error is None) == (event.to_dict() is not None)
    if not event.ok:
        assert event.error.reason
        assert event.error.message


@given(any_line)
@example(b"Dec 25 10:00:00 web1 sshd[1]: \xff\x00\x1b[2J")
def test_the_original_line_can_always_be_recovered(line):
    event = ls.parse(line, format="authlog")
    if not event.ok:
        assert event.error.raw == line
        return
    data = event.to_dict()
    exact = data["unmapped"].get("raw_data_base64")
    if exact is None:
        assert data["raw_data"].encode() == line
    else:
        assert base64.b64decode(exact) == line
        assert data["raw_data"] == line.decode("utf-8", "replace")


@given(any_line)
def test_json_is_one_line_without_control_characters(line):
    text = ls.parse(line, format="authlog").to_json()
    if text is not None:
        assert not any(ord(c) < 32 or 127 <= ord(c) < 160 or c in "\u2028\u2029" for c in text)
        assert json.loads(text) == ls.parse(line, format="authlog").to_dict()


@settings(max_examples=60, deadline=None)
@given(st.lists(any_line, max_size=30), st.booleans())
def test_files_and_single_lines_agree_and_every_line_is_accounted_for(lines, compressed):
    data = b"".join(line + b"\n" for line in lines)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "x"
        path.write_bytes(gzip.compress(data) if compressed else data)
        batches = list(ls.parse_file(path, format="authlog", year=2026, tz="UTC"))
    dicts = [event for batch in batches for event in batch.to_dicts()]
    errors = {error.line_number: error for batch in batches for error in batch.errors}
    assert len(dicts) + len(errors) + sum(batch.blank_lines for batch in batches) == len(lines)

    singles = [ls.parse(line, format="authlog", year=2026, tz="UTC") for line in lines]
    assert [event.to_dict() for event in singles if event.ok] == dicts
    for number, (line, event) in enumerate(zip(lines, singles, strict=True), 1):
        if line and not event.ok:
            assert (errors[number].reason, errors[number].raw) == (event.error.reason, line)
