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
    "<13>",
    "<34>1 2026-12-25T10:00:00.5Z web1 ",
    "<34>1 - - ",
    '203.0.113.9 - - [25/Dec/2026:10:00:00 +0000] "',
    "203.0.113.9 - ",
    "CEF:0|a|b|1|2|n|5|",
    "<134>Dec 25 10:00:00 fw1 CEF:0|a|",
    "LEEF:1.0|a|b|1|id|",
    "<134>Dec 25 10:00:00 fw1 LEEF:2.0|a|b|1|id|^|",
    "",
]
PROGRAMS = [
    "sshd[1]: ",
    "sudo: ",
    "su[1]: ",
    "CRON[2]: ",
    "kernel: ",
    "sshd 1 - - ",
    "app - ID1 [a@1 ",
    "",
    "- - - ",
    'GET /a?b HTTP/1.1" 200 5 "-" "',
]
PIECES = [
    "Failed password for ", "Accepted publickey for ", "invalid user ", "Invalid user ", " from ", "203.0.113.9",
    " port ", "4711", " ssh2", ": ", " [preauth]", "Connection closed by ", "Disconnecting ", "pam_unix(sshd:auth): ",
    "authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=", " user=", "session opened for user ", " by ",
    "(uid=0)", " : ", "TTY=pts/0 ; ", "PWD=/ ; ", "USER=root ; ", "COMMAND=/bin/ls", "message repeated 2 times: [", "]",
    'x="', '"', '\\', '\\"', "[b@2", "=", "-", "\ufeff",
    '] "', " [25/Dec/2026:10:00:00 +0000]", "GET ", " HTTP/1.1", '" 404 ', "://", "@", "?", "\\x41", "\\xff",
    "|", "src=", " dst=", " dpt=", " rt=", " act=", " suser=", "Dec 25 2026 10:00:00 ", "1798192800000", "CEF:0|",
    "\\=", "\\n",
    "\tsrc=", "\tdst=", "\tdstPort=", "^usrName=", "\tdevTime=", "\tdevTimeFormat=", "MMM dd yyyy HH:mm:ss",
    "yyMMdd", "z", "#011", "x5E|", "LEEF:1.0|",
]  # fmt: skip
messages = st.lists(st.sampled_from(PIECES) | st.text(max_size=8), max_size=12).map("".join)
log_text = st.builds(lambda h, p, m: h + p + m, st.sampled_from(HEADERS), st.sampled_from(PROGRAMS), messages)
formats = st.sampled_from(ls.FORMATS)
one_line = log_text.map(lambda text: text.replace("\n", " ").rstrip("\r"))
any_line = one_line.map(lambda text: text.encode("utf-8", "surrogatepass")) | st.binary(max_size=200).map(
    lambda data: data.replace(b"\n", b"").rstrip(b"\r")
)


@given(st.text() | st.binary() | log_text, st.sampled_from(["auto", *ls.FORMATS]))
def test_parse_never_raises_and_returns_an_event_or_an_error(line, format):
    event = ls.parse(line, format=format)
    assert event.ok == (event.error is None) == (event.to_dict() is not None)
    if not event.ok:
        assert event.error.reason
        assert event.error.message


@given(any_line, formats)
@example(b"Dec 25 10:00:00 web1 sshd[1]: \xff\x00\x1b[2J", "authlog")
@example(b'<34>1 - - - - - [\xff \xfe="\x00"] \xef\xbb\xbf\x1b[2J', "syslog5424")
def test_the_original_line_can_always_be_recovered(line, format):
    event = ls.parse(line, format=format)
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


@given(any_line, formats)
def test_json_is_one_line_without_control_characters(line, format):
    event = ls.parse(line, format=format)
    text = event.to_json()
    if text is not None:
        assert not any(ord(c) < 32 or 127 <= ord(c) < 160 or c in "\u2028\u2029" for c in text)
        assert json.loads(text) == event.to_dict()


@settings(max_examples=60, deadline=None)
@given(st.lists(any_line, max_size=30), st.booleans(), formats)
def test_files_and_single_lines_agree_and_every_line_is_accounted_for(lines, compressed, format):
    data = b"".join(line + b"\n" for line in lines)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "x"
        path.write_bytes(gzip.compress(data) if compressed else data)
        batches = list(ls.parse_file(path, format=format, year=2026, tz="UTC"))
    dicts = [event for batch in batches for event in batch.to_dicts()]
    errors = {error.line_number: error for batch in batches for error in batch.errors}
    assert len(dicts) + len(errors) + sum(batch.blank_lines for batch in batches) == len(lines)

    singles = [ls.parse(line, format=format, year=2026, tz="UTC") for line in lines]
    expected = [event.to_dict() for event in singles if event.ok]
    for event in (*expected, *dicts):
        # Without a time in the line, one uses the present and the other the file's date.
        if "time" in event["unmapped"].get("time_inferred", []):
            del event["time"]
    assert expected == dicts
    for number, (line, event) in enumerate(zip(lines, singles, strict=True), 1):
        if line and not event.ok:
            assert (errors[number].reason, errors[number].raw) == (event.error.reason, line)


# RFC 5424 section 6: SD-NAME is 1 to 32 printable ASCII characters without = ] " or space.
names = st.text(st.characters(min_codepoint=33, max_codepoint=126, exclude_characters='=]"'), min_size=1, max_size=32)
values = st.text(st.characters(exclude_characters="\n", exclude_categories=["Cs"]), max_size=20)
elements = st.dictionaries(
    names, st.dictionaries(names, st.lists(values, min_size=1, max_size=3), max_size=4), max_size=4
)


def escape(value):
    return value.replace("\\", r"\\").replace('"', r"\"").replace("]", r"\]")


@given(elements, values.filter(lambda text: not text.startswith("\ufeff") and not text.endswith("\r")))
def test_structured_data_survives_a_round_trip(data, message):
    text = ""
    for element, params in data.items():
        text += f"[{element}"
        for name, repeats in params.items():
            text += "".join(f' {name}="{escape(value)}"' for value in repeats)
        text += "]"
    event = ls.parse(f"<34>1 2026-12-25T10:00:00Z web1 app - - {text or '-'} {message}", format="syslog5424").to_dict()
    expected = {e: {n: vs[0] if len(vs) == 1 else vs for n, vs in params.items()} for e, params in data.items()}
    assert event["unmapped"].get("structured_data", {}) == expected
    assert event["message"] == message
    assert "nonstandard_header" not in event["unmapped"].get("parse_warnings", [])


def apache_escape(text):
    """ap_escape_logitem in httpd's server/util.c."""
    short = {8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 13: "\\r", 34: '\\"', 92: "\\\\"}
    return "".join(short.get(b) or (chr(b) if 32 <= b < 127 else f"\\x{b:02x}") for b in text.encode())


def nginx_escape(text):
    """ngx_http_log_escape in nginx's ngx_http_log_module.c."""
    return "".join(chr(b) if 32 <= b < 127 and b not in b'"\\' else f"\\x{b:02X}" for b in text.encode())


sent = st.lists(
    st.sampled_from([" ", '"', "\\", '] "', " [25/Dec/2026:10:00:00 +0000]", ' "GET /x HTTP/1.1" 200 1', "-"])
    | st.text(st.characters(exclude_categories=["Cs"]), max_size=5),
    max_size=8,
).map("".join)


@given(sent, sent, sent, sent, st.sampled_from([apache_escape, nginx_escape]))
def test_nothing_a_client_sends_moves_into_another_field(user, path, referrer, agent, escape):
    name = escape(user) or '""'
    text = f'203.0.113.9 - {name} [25/Dec/2026:10:00:00 +0000] "GET /{escape(path)} HTTP/1.1" 403 7 '
    text += f'"{escape(referrer)}" "{escape(agent)}"'
    event = ls.parse(text).to_dict()

    def known(value):
        return None if value == "-" else value

    assert event["src_endpoint"] == {"ip": "203.0.113.9"}
    assert event.get("actor", {}).get("user", {}).get("name") == known(user)
    assert event["http_response"] == {"code": 403, "body_length": 7}
    request = event["http_request"]
    query = request["url"].get("query_string")
    assert request["url"]["path"] + ("" if query is None else f"?{query}") == f"/{path}"
    assert (request.get("referrer"), request.get("user_agent")) == (known(referrer), known(agent))
    assert set(event["unmapped"]) <= {"parse_warnings"}


def cef_header(text):
    return text.replace("\\", r"\\").replace("|", r"\|").replace("\n", " ")


def cef_value(text):
    return text.replace("\\", r"\\").replace("=", r"\=").replace("\n", r"\n").replace("\r", r"\r")


tricky = st.lists(
    st.sampled_from([" ", "|", "\\", "=", " src=6.6.6.6", " act=allow", "\n", "\r", '"', "CEF:0|"])
    | st.text(st.characters(exclude_categories=["Cs"]), max_size=5),
    max_size=8,
).map("".join)


@given(tricky, tricky, st.dictionaries(st.from_regex(r"\Ax[A-Za-z0-9]{0,6}\Z"), tricky, max_size=5), tricky)
def test_no_cef_value_moves_into_another_field(product, name, custom, user):
    pairs = "".join(f"{key}={cef_value(value)} " for key, value in custom.items())
    text = f"CEF:0|v|{cef_header(product)}|1|2|{cef_header(name)}|5|suser={cef_value(user)} {pairs}src=203.0.113.9 "
    text += "dst=192.0.2.1 dpt=22 act=deny"
    event = ls.parse(text).to_dict()
    assert event["src_endpoint"] == {"ip": "203.0.113.9"}
    assert event["dst_endpoint"] == {"ip": "192.0.2.1", "port": 22}
    assert event["action"] == "Denied"
    assert event["metadata"]["product"]["name"] == (product.replace("\n", " ") or "unknown")
    assert event["message"] == name.replace("\n", " ")
    assert event.get("actor", {}).get("user", {}).get("name") == (user or None)
    assert event["unmapped"]["extension"] == {**custom, "act": "deny"} | ({} if user else {"suser": ""})
    assert set(event["unmapped"].get("parse_warnings", [])) <= {"control_characters"}


@given(
    st.sampled_from([("^", "^"), ("x1f", "\x1f"), ("0xA6", "\xa6"), ("|", "|"), ("", "\t"), (None, "\t")]),
    tricky,
    st.dictionaries(st.from_regex(r"\Ax[A-Za-z0-9]{0,6}\Z"), tricky, max_size=5),
    tricky,
)
def test_no_leef_value_moves_into_another_attribute(delimiter, product, custom, user):
    # LEEF has no escapes, so its guide tells senders to keep separators out of values.
    written, separator = delimiter
    clean = str.maketrans({separator: "_", "\n": "_", "\r": "_"})
    product, user = product.replace("|", "_").replace("\n", "_"), user.translate(clean)
    custom = {key: value.translate(clean) for key, value in custom.items()}
    head = f"LEEF:1.0|v|{product}|1|id|" if written is None else f"LEEF:2.0|v|{product}|1|id|{written}|"
    pairs = {"usrName": user, **custom, "src": "203.0.113.9", "dst": "192.0.2.1", "dstPort": "22"}
    event = ls.parse(head + separator.join(f"{key}={value}" for key, value in pairs.items())).to_dict()
    assert event["src_endpoint"] == {"ip": "203.0.113.9"}
    assert event["dst_endpoint"] == {"ip": "192.0.2.1", "port": 22}
    assert event["metadata"]["product"]["name"] == (product or "unknown")
    assert event.get("actor", {}).get("user", {}).get("name") == (user or None)
    assert event["unmapped"].get("attributes", {}) == custom | ({} if user else {"usrName": ""})
    assert set(event["unmapped"].get("parse_warnings", [])) <= {"control_characters"}
