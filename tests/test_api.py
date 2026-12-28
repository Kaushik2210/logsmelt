"""The public Python API: parse, parse_file and their result objects."""

import gzip
import json
import os
from datetime import UTC, datetime

import logsmelt as ls
import polars as pl
import pyarrow as pa
import pytest

GOOD = "2026-12-25T10:00:00Z web1 sshd[7]: Failed password for root from 203.0.113.9 port 4711 ssh2"
OTHER = "2026-12-25T10:00:01Z web1 systemd-logind[8]: New session 3 of user alice."


@pytest.fixture
def log(tmp_path):
    def write(content, name="auth.log", modified=None):
        path = tmp_path / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        if modified:
            stamp = modified.timestamp()
            os.utime(path, (stamp, stamp))
        return path

    return write


def all_dicts(path, **options):
    return [event for batch in ls.parse_file(path, **options) for event in batch.to_dicts()]


def test_parse_returns_an_ocsf_event():
    event = ls.parse(GOOD)
    assert event.ok
    assert event.format == "authlog"
    assert event.error is None
    data = event.to_dict()
    assert data["class_uid"] == 3002
    assert data["src_endpoint"] == {"ip": "203.0.113.9", "port": 4711}
    assert data["is_remote"] is True
    assert json.loads(event.to_json()) == data


def test_bytes_and_text_give_the_same_event():
    assert ls.parse(GOOD.encode()).to_dict() == ls.parse(GOOD).to_dict()


def test_a_bad_line_is_an_error_value_not_an_exception():
    event = ls.parse("hello")
    assert not event.ok
    assert event.format == "unknown"
    assert event.error.reason == "unknown_format"
    assert event.error.line_number is None
    assert event.error.raw == b"hello"
    assert event.to_dict() is None
    assert event.to_json() is None


def test_text_that_cannot_be_encoded_still_parses():
    line = GOOD.replace("root", "\udcff")  # what open(..., errors="surrogateescape") gives for byte FF
    data = ls.parse(line).to_dict()
    assert "raw_data_base64" in data["unmapped"]
    assert ls.parse("\ud800").error.reason == "unknown_format"


def test_misuse_raises():
    with pytest.raises(ValueError, match="nope"):
        ls.parse(GOOD, format="nope")
    with pytest.raises(ValueError, match="Mars"):
        ls.parse(GOOD, tz="Mars/Olympus")
    with pytest.raises(TypeError):
        ls.parse(42)
    with pytest.raises(FileNotFoundError, match=r"missing\.log"):
        ls.parse_file("missing.log")
    with pytest.raises(ValueError, match="threads"):
        ls.parse_file(__file__, threads=0)


def test_line_limit_applies_to_single_lines_too():
    event = ls.parse(GOOD, limits=ls.Limits(max_line_bytes=20))
    assert event.error.reason == "line_too_long"
    assert event.error.raw == GOOD.encode()[:20]


def test_limits_have_the_documented_defaults():
    limits = ls.Limits()
    assert limits.max_line_bytes == 64 * 1024
    assert limits.max_decompressed_bytes == 8 * 1024**3
    assert limits.max_record_bytes == 1024 * 1024
    assert limits.max_fields == 10_000
    assert limits.max_depth == 32
    assert repr(limits) == (
        "Limits(max_line_bytes=65536, max_record_bytes=1048576, max_decompressed_bytes=8589934592, "
        "max_fields=10000, max_depth=32)"
    )


def test_field_limit_applies_to_lines_and_files(log):
    line = '<34>1 - web1 app - - [a@1 x="1" y="2" z="3"] hello'
    assert ls.parse(line, limits=ls.Limits(max_fields=3)).ok
    limits = ls.Limits(max_fields=2)
    event = ls.parse(line, limits=limits)
    assert (event.error.reason, event.error.raw) == ("too_many_fields", line.encode())
    (batch,) = ls.parse_file(log(f"{line}\n<34>1 - web1 app - - - fine\n"), limits=limits)
    assert [(error.line_number, error.reason) for error in batch.errors] == [(1, "too_many_fields")]
    assert len(batch.to_dicts()) == 1


def test_a_line_without_a_time_gets_the_reference_time(log):
    line = "<34>1 - web1 app - - - hello"
    before = datetime.now(UTC).timestamp() * 1000
    data = ls.parse(line).to_dict()
    # Before Python 3.13, its clock on Windows can be 16 ms behind the one Rust uses.
    assert before - 1 <= data["time"] <= datetime.now(UTC).timestamp() * 1000 + 20
    assert data["unmapped"]["time_inferred"] == ["time"]
    modified = datetime(2026, 3, 1, tzinfo=UTC)
    (data,) = all_dicts(log(line, modified=modified))
    assert data["time"] == modified.timestamp() * 1000


def test_structured_data_becomes_nested_dicts():
    event = ls.parse('<165>1 2026-12-25T10:00:00Z web1 app 7 ID1 [a@1 x="say \\"hi\\"" x="2"][__proto__ é="\\]"] hello')
    assert event.format == "syslog5424"
    data = event.to_dict()
    assert data["message"] == "hello"
    assert data["unmapped"] == {
        "pid": "7",
        "msgid": "ID1",
        "structured_data": {"__proto__": {"é": "]"}, "a@1": {"x": ['say "hi"', "2"]}},
        "parse_warnings": ["nonstandard_header"],
    }
    assert json.loads(event.to_json()) == data


def test_a_file_may_mix_syslog_formats(log):
    old = "Dec 25 10:00:00 web1 kernel: usb 1-1: new device"
    new = "<34>1 2026-12-25T10:00:00Z 192.0.2.7 app - - - hello"
    ssh = "Dec 25 10:00:00 web1 sshd[7]: Failed password for root from 203.0.113.9 port 4711 ssh2"
    (batch,) = ls.parse_file(
        log(f"{old}\n{old}\n{new}\n{ssh}\nhello\n", modified=datetime(2026, 12, 25, 12, tzinfo=UTC))
    )
    assert batch.format == "syslog3164"
    assert [event["class_uid"] for event in batch.to_dicts()] == [0, 0, 0, 3002]
    assert [error.line_number for error in batch.errors] == [5]
    frame = pl.DataFrame(batch.to_arrow())
    assert frame["device_hostname"].to_list() == ["web1", "web1", None, "web1"]
    assert frame["device_ip"].to_list() == [None, None, "192.0.2.7", None]
    # Naming the format means that format only.
    (batch,) = ls.parse_file(log(f"{old}\n{new}\n"), format="syslog3164")
    assert [error.reason for error in batch.errors] == ["missing_header"]


def test_access_logs_in_every_output(log):
    line = '203.0.113.9 - bob [25/Dec/2026:10:00:00 +0530] "{}" 404 153 "http://a.example/" "x\\x22y"'
    requests = ["GET /a?b=1 HTTP/1.1", "BREW http://c.example/pot HTTP/1.1", "\\x16\\x03"]
    text = "".join(line.format(request) + "\n" for request in requests)
    (batch,) = ls.parse_file(log(text + GOOD + "\n", name="access.log"))
    assert batch.format == "combined"
    assert not batch.errors
    get, brew, tls, ssh = batch.to_dicts()
    assert [json.loads(line) for line in batch.to_jsonl().splitlines()] == [get, brew, tls, ssh]
    assert get["time"] == datetime(2026, 12, 25, 4, 30, tzinfo=UTC).timestamp() * 1000
    assert get["http_request"]["user_agent"] == 'x"y'
    assert ssh["class_uid"] == 3002

    rows = pl.DataFrame(batch.to_arrow()).rows(named=True)
    for row, event in zip(rows, (get, brew, tls, ssh), strict=True):
        request, response = event.get("http_request", {}), event.get("http_response", {})
        url = request.get("url", {})
        assert row["activity_name"] == event.get("activity_name")
        assert row["actor_user_name"] == event.get("actor", {}).get("user", {}).get("name")
        assert row["http_method"] == request.get("http_method")
        assert row["http_version"] == request.get("version")
        assert row["url_string"] == url.get("url_string")
        assert row["url_hostname"] == url.get("hostname")
        assert row["url_path"] == url.get("path")
        assert row["url_query_string"] == url.get("query_string")
        assert row["referrer"] == request.get("referrer")
        assert row["user_agent"] == request.get("user_agent")
        assert row["http_response_code"] == response.get("code")
        assert row["http_response_body_length"] == response.get("body_length")
    assert [row["http_method"] for row in rows] == ["GET", None, None, None]
    assert [row["activity_name"] for row in rows] == [None, "BREW", None, None]


def test_cef_in_every_output(log):
    head = "CEF:0|Acme|Wall|2.1|42|Connection denied|5|"
    lines = [
        head + "src=203.0.113.9 spt=4711 dst=192.0.2.1 dpt=22 proto=TCP app=SSH act=drop rt=1798192800000",
        "Dec 25 10:00:00 fw1 " + head + r"suser=CORP\\bob msg=a \= b",
        "CEF:0|cut off",
    ]
    # Half of the lines are not enough to say what the file is.
    (batch,) = ls.parse_file(log("\n".join([*lines, GOOD]), name="mixed.log"))
    assert batch.format == "unknown"
    (batch,) = ls.parse_file(log("\n".join([*lines, GOOD, lines[0]]), name="fw.log"))
    assert batch.format == "cef"
    assert [(e.line_number, e.reason) for e in batch.errors] == [(3, "missing_fields")]
    denied, base, ssh, again = batch.to_dicts()
    assert denied == again
    assert [json.loads(line) for line in batch.to_jsonl().splitlines()] == [denied, base, ssh, again]
    assert [event["class_uid"] for event in (denied, base, ssh)] == [4001, 0, 3002]
    assert base["unmapped"]["extension"] == {"msg": "a = b"}

    rows = pl.DataFrame(batch.to_arrow()).rows(named=True)
    for row, event in zip(rows, (denied, base, ssh, again), strict=True):
        product = event["metadata"]["product"]
        assert (row["product_name"], row["product_vendor_name"]) == (product["name"], product.get("vendor_name"))
        assert (row["event_code"], row["message"]) == (event["metadata"]["event_code"], event["message"])
        assert row["action"] == event.get("action")
        assert row["protocol_name"] == event.get("connection_info", {}).get("protocol_name")
        assert row["app_protocol_name"] == event.get("app_protocol_name")
        assert row["actor_user_name"] == event.get("actor", {}).get("user", {}).get("name")
        assert row["dst_port"] == event.get("dst_endpoint", {}).get("port")
    assert [row["action"] for row in rows] == ["Denied", None, None, "Denied"]
    assert rows[1]["actor_user_name"] == "CORP\\bob"


def test_leef_in_every_output(log):
    head = "LEEF:1.0|Acme|Wall|2.1|Connection denied|"
    lines = [
        head + "src=203.0.113.9\tsrcPort=4711\tdst=192.0.2.1\tdstPort=22\tproto=TCP\tdevTime=1798192800000",
        "Dec 25 10:00:00 fw1 LEEF:2.0|Acme|Vault|3|login|^|usrName=CORP\\bob^sev=9^msg=a = b",
        "LEEF:1.0|cut off",
    ]
    (batch,) = ls.parse_file(log("\n".join([*lines, GOOD, lines[0]]), name="fw.log"))
    assert batch.format == "leef"
    assert [(e.line_number, e.reason) for e in batch.errors] == [(3, "missing_fields")]
    denied, base, ssh, again = batch.to_dicts()
    assert denied == again
    assert [json.loads(line) for line in batch.to_jsonl().splitlines()] == [denied, base, ssh, again]
    assert [event["class_uid"] for event in (denied, base, ssh)] == [4001, 0, 3002]
    assert base["unmapped"]["attributes"] == {"sev": "9", "msg": "a = b"}

    rows = pl.DataFrame(batch.to_arrow()).rows(named=True)
    for row, event in zip(rows, (denied, base, ssh, again), strict=True):
        product = event["metadata"]["product"]
        assert (row["product_name"], row["product_vendor_name"]) == (product["name"], product.get("vendor_name"))
        assert (row["event_code"], row["message"]) == (event["metadata"]["event_code"], event["message"])
        assert row["severity_id"] == event["severity_id"]
        assert row["protocol_name"] == event.get("connection_info", {}).get("protocol_name")
        assert row["actor_user_name"] == event.get("actor", {}).get("user", {}).get("name")
        assert row["dst_port"] == event.get("dst_endpoint", {}).get("port")
    assert (rows[0]["protocol_name"], rows[1]["actor_user_name"]) == ("tcp", "CORP\\bob")


def trail(**changes):
    record = {
        "eventVersion": "1.11",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"},
        "eventTime": "2026-12-25T10:00:00Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "awsRegion": "eu-west-1",
        "sourceIPAddress": "203.0.113.9",
        "userAgent": "aws-cli/2.30",
        "requestParameters": {"key": "é", "n": [1, 2.5, -0.0, 10**25, True, None, {"deep": []}]},
        "responseElements": None,
        "requestID": "REQ1",
        "eventID": "E1",
        "eventType": "AwsApiCall",
        "recipientAccountId": "111122223333",
        "eventCategory": "Data",
        "additionalEventData": {"bytes": 7},
    }
    return {name: value for name, value in {**record, **changes}.items() if value is not ...}


@pytest.mark.parametrize("indent", [None, 4])
@pytest.mark.parametrize("pack", [bytes, gzip.compress])
def test_a_cloudtrail_file_in_every_output(log, indent, pack):
    role = {
        "type": "AssumedRole",
        "arn": "arn:aws:sts::111122223333:assumed-role/Admin/x",
        "accountId": "111122223333",
        "accessKeyId": "ASIAEXAMPLE",
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/Admin", "userName": "Admin"},
            "attributes": {"creationDate": "2026-12-25T09:00:00Z", "mfaAuthenticated": "false"},
        },
    }
    login = {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "requestParameters": None}
    records = [
        trail(),
        trail(userIdentity=role, sourceIPAddress="ecs.amazonaws.com", errorCode="AccessDenied"),
        trail(eventVersion="2.0"),
        trail(**login, responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "Yes"}),
        trail(
            eventSource="iam.amazonaws.com",
            eventName="AddUserToGroup",
            requestParameters={"groupName": "admins", "userName": "bob"},
        ),
    ]
    text = json.dumps({"Records": records}, indent=indent)
    (batch,) = ls.parse_file(log(pack(text.encode()), name="trail.json"))
    assert batch.format == "cloudtrail"
    assert [(e.line_number, e.reason) for e in batch.errors] == [(3, "unsupported_version")]
    assert json.loads(batch.errors[0].raw) == records[2]
    events = batch.to_dicts()
    assert [json.loads(line) for line in batch.to_jsonl().splitlines()] == events
    assert [event["class_uid"] for event in events] == [6003, 6003, 3002, 3006]
    assert events[0]["api"]["request"]["data"] == records[0]["requestParameters"]
    assert json.loads(events[0]["raw_data"]) == records[0]

    def get(event, *path):
        for name in path:
            event = event.get(name, {})
        return event if event != {} else None

    columns = {
        "event_uid": ("metadata", "uid"),
        "product_vendor_name": ("metadata", "product", "vendor_name"),
        "status_code": ("status_code",),
        "user_name": ("user", "name"),
        "group_name": ("group", "name"),
        "is_mfa": ("is_mfa",),
        "user_agent": ("http_request", "user_agent"),
        "src_ip": ("src_endpoint", "ip"),
        "src_domain": ("src_endpoint", "domain"),
        "actor_user_name": ("actor", "user", "name"),
        "actor_user_uid": ("actor", "user", "uid"),
        "actor_user_type": ("actor", "user", "type"),
        "actor_user_account_uid": ("actor", "user", "account", "uid"),
        "actor_session_credential_uid": ("actor", "session", "credential_uid"),
        "actor_session_issuer": ("actor", "session", "issuer"),
        "actor_session_is_mfa": ("actor", "session", "is_mfa"),
        "actor_application_name": ("actor", "application", "name"),
        "api_operation": ("api", "operation"),
        "api_service_name": ("api", "service", "name"),
        "api_request_uid": ("api", "request", "uid"),
        "cloud_provider": ("cloud", "provider"),
        "cloud_region": ("cloud", "region"),
        "cloud_account_uid": ("cloud", "account", "uid"),
    }
    rows = pl.DataFrame(batch.to_arrow()).rows(named=True)
    for row, event in zip(rows, events, strict=True):
        assert {name: row[name] for name in columns} == {name: get(event, *path) for name, path in columns.items()}
        for column, part in (("api_request_data", "request"), ("api_response_data", "response")):
            assert (row[column] and json.loads(row[column])) == get(event, "api", part, "data")
    assert [row["line_number"] for row in rows] == [1, 2, 4, 5]
    assert [row["is_mfa"] for row in rows] == [None, None, True, None]


def test_cloudtrail_as_json_lines_and_alone(log):
    lines = [json.dumps(trail()), json.dumps(trail(eventID="E2")), '{"eventVersion": "1.11"', json.dumps({"a": 1})]
    (batch,) = ls.parse_file(log("\n".join(lines)))
    # Half of them are records, which is not a majority.
    assert batch.format == "unknown"
    (batch,) = ls.parse_file(log("\n".join([*lines, lines[0]])))
    assert batch.format == "cloudtrail"
    assert [(e.line_number, e.reason) for e in batch.errors] == [(3, "malformed_json"), (4, "missing_fields")]
    pretty = ls.parse(json.dumps(trail(), indent=2))
    assert (pretty.ok, pretty.format) == (True, "cloudtrail")


def test_json_limits_apply_to_lines_and_files(log):
    nested = trail(requestParameters={"a": {"b": {"c": 1}}})
    whole = json.dumps({"Records": [trail(), nested]})
    for limits, reason in (
        (ls.Limits(max_depth=3), "too_deep"),
        (ls.Limits(max_fields=22), "too_many_fields"),
        (ls.Limits(max_record_bytes=len(json.dumps(nested))), "line_too_long"),
    ):
        batches = list(ls.parse_file(log(whole), limits=limits))
        assert {error.reason for batch in batches for error in batch.errors} == {reason}
    assert ls.parse(json.dumps(nested), limits=ls.Limits(max_record_bytes=50)).error.reason == "line_too_long"
    assert ls.parse(json.dumps(nested), limits=ls.Limits(max_line_bytes=50)).ok


def test_a_cut_cloudtrail_file_is_reported(log):
    text = json.dumps({"Records": [trail(), trail()]})
    (batch,) = ls.parse_file(log(text[:-30]))
    assert len(batch.to_dicts()) == 1
    assert [(e.line_number, e.reason) for e in batch.errors] == [(2, "cut_short")]


def test_cef_and_leef_inside_a_syslog_file(log):
    syslog = "<13>Dec 25 10:00:00 web1 app: hello\n"
    (batch,) = ls.parse_file(
        log(syslog * 3 + "<134>Dec 25 10:00:00 fw1 CEF:0|a|b|1|2|n|3|k=v\n<13>LEEF:1.0|a|b|1|2|\n")
    )
    assert batch.format == "syslog3164"
    assert [event["metadata"]["log_format"] for event in batch.to_dicts()] == ["syslog"] * 3 + ["cef", "leef"]


def test_file_with_good_bad_and_blank_lines(log):
    path = log(f"{GOOD}\n\nnot a log line\n{OTHER}\n")
    (batch,) = ls.parse_file(path)
    assert batch.format == "authlog"
    assert (batch.first_line, batch.line_count, batch.blank_lines) == (1, 3, 1)
    assert [event["class_uid"] for event in batch.to_dicts()] == [3002, 0]
    (error,) = batch.errors
    assert (error.line_number, error.reason, error.raw) == (3, "missing_header", b"not a log line")
    assert error.message
    assert "missing_header" in repr(error)


def test_every_output_agrees(log):
    (batch,) = ls.parse_file(log(f"{GOOD}\nbad\n{OTHER}\n" * 700))
    dicts = batch.to_dicts()
    assert [json.loads(line) for line in batch.to_jsonl().splitlines()] == dicts
    assert batch.to_jsonl().endswith(b"\n")
    frame = pl.from_arrow(pa.table(batch.to_arrow()))
    assert len(dicts) == len(frame) == 1400
    assert len(batch.errors) == 700
    for row, event in zip(frame.iter_rows(named=True), dicts, strict=True):
        assert row["class_uid"] == event["class_uid"]
        assert row["time"] == datetime.fromtimestamp(event["time"] / 1000, UTC)
        assert row["raw_data"] == event["raw_data"]
        assert row["message"] == event["message"]
        assert row["user_name"] == event.get("user", {}).get("name")
        assert row["src_ip"] == event.get("src_endpoint", {}).get("ip")
        assert row["src_port"] == event.get("src_endpoint", {}).get("port")
        assert json.loads(row["unmapped"]) == event["unmapped"]
    assert frame["line_number"].to_list()[:4] == [1, 3, 4, 6]


def test_arrow_goes_straight_into_polars(log):
    (batch,) = ls.parse_file(log(GOOD))
    frame = pl.DataFrame(batch.to_arrow())
    assert frame["src_ip"].to_list() == ["203.0.113.9"]


def test_arrow_columns_do_not_depend_on_the_content(log):
    (first,) = ls.parse_file(log(GOOD))
    (second,) = ls.parse_file(log("junk", name="b"), format="authlog")
    assert pa.table(first.to_arrow()).schema == pa.table(second.to_arrow()).schema
    assert pa.table(second.to_arrow()).num_rows == 0


def test_line_numbers_continue_across_batches(log):
    path = log(f"{GOOD}\n" * 20_000 + "bad\n")
    batches = list(ls.parse_file(path))
    assert len(batches) > 1
    assert batches[1].first_line == batches[0].line_count + 1
    assert [e.line_number for b in batches for e in b.errors] == [20_001]


def test_threads_do_not_change_the_result(log):
    path = log("".join(GOOD.replace("4711", str(n)) + "\n" for n in range(1, 20_000)))
    outputs = {n: b"".join(b.to_jsonl() for b in ls.parse_file(path, threads=n)) for n in (None, 1, 3)}
    assert outputs[None] == outputs[1] == outputs[3]
    assert [json.loads(line)["src_endpoint"]["port"] for line in outputs[1].splitlines()] == list(range(1, 20_000))


def test_gzip_and_its_limit(log):
    path = log(gzip.compress(f"{GOOD}\n".encode() * 100), name="auth.log.1")
    assert len(all_dicts(path)) == 100
    (batch,) = ls.parse_file(path, limits=ls.Limits(max_decompressed_bytes=(len(GOOD) + 1) * 3 + 5))
    assert len(batch.to_dicts()) == 3
    assert [(e.reason, e.line_number) for e in batch.errors] == [("decompressed_too_large", 4)]


def test_missing_year_comes_from_the_file_date(log):
    path = log(GOOD.replace("2026-12-25T10:00:00Z", "Mar  4 10:00:00"), modified=datetime(2019, 6, 1, tzinfo=UTC))
    (event,) = all_dicts(path)
    assert event["time"] == datetime(2019, 3, 4, 10, tzinfo=UTC).timestamp() * 1000
    assert event["unmapped"]["time_inferred"] == ["year", "timezone"]
    (event,) = all_dicts(path, year=2018, tz="+05:30")
    assert event["time"] == datetime(2018, 3, 4, 4, 30, tzinfo=UTC).timestamp() * 1000
    assert "time_inferred" not in event["unmapped"]


def test_an_unrecognised_file_stays_unknown(log):
    (batch,) = ls.parse_file(log(f"{OTHER}\n" * 3))
    assert batch.format == "unknown"
    assert {e.reason for e in batch.errors} == {"unknown_format"}
    # Saying what the file is turns the same lines into base events.
    assert len(all_dicts(log(f"{OTHER}\n" * 3), format="authlog")) == 3


def test_an_empty_file_has_no_batches(log):
    assert list(ls.parse_file(log(b""))) == []


def test_versions():
    assert ls.OCSF_VERSION == "1.10.0"
    assert ls.FORMATS == ("authlog", "syslog3164", "syslog5424", "combined", "cef", "leef", "cloudtrail")
    assert ls.__version__
