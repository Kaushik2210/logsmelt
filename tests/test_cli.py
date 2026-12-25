"""logsmelt parse FILE --format auto --out events.jsonl"""

import json
import subprocess
import sys

import pytest

GOOD = "2026-12-25T10:00:00Z web1 sshd[7]: Invalid user bob from 203.0.113.9 port 4711"
BASE = "2026-12-25T10:00:00Z web1 sshd[7]: Server listening on 0.0.0.0 port 22."


def run(*args):
    return subprocess.run([sys.executable, "-m", "logsmelt", *map(str, args)], capture_output=True, check=False)


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(f"{GOOD}\nbroken \x1b[31m\n\n{BASE}\n", encoding="utf8")
    return path


def test_events_and_errors_go_to_their_files(log, tmp_path):
    out, errors = tmp_path / "events.jsonl", tmp_path / "errors.jsonl"
    result = run("parse", log, "--format", "auto", "--out", out, "--errors", errors)
    assert result.returncode == 0
    assert [json.loads(x)["class_uid"] for x in out.read_bytes().splitlines()] == [3002, 0]
    (error,) = [json.loads(x) for x in errors.read_bytes().splitlines()]
    assert error == {
        "line_number": 2,
        "reason": "missing_header",
        "message": error["message"],
        "raw": "broken \x1b[31m",
    }
    assert b"\x1b" not in errors.read_bytes()
    summary = result.stderr.decode()
    assert "2 events (1 base events), 1 errors, 1 blank" in summary


def test_default_output_is_stdout_and_failed_lines_are_mentioned(log):
    result = run("parse", log)
    assert len(result.stdout.splitlines()) == 2
    assert b"--errors" in result.stderr


def test_it_refuses_to_overwrite_its_input(log):
    before = log.read_bytes()
    for option in ("--out", "--errors"):
        result = run("parse", log, option, log)
        assert result.returncode == 2
        assert log.read_bytes() == before


def test_problems_with_arguments_or_files(tmp_path, log):
    assert run("parse", tmp_path / "missing").returncode == 1
    assert run("parse", log, "--tz", "Mars/Olympus").returncode == 2
    assert run("parse", log, "--format", "nope").returncode == 2


def test_a_file_that_could_not_be_read_to_the_end_fails(tmp_path):
    import gzip

    path = tmp_path / "x.gz"
    path.write_bytes(gzip.compress(f"{GOOD}\n".encode() * 5000)[:-20])
    result = run("parse", path, "--out", tmp_path / "o")
    assert result.returncode == 1
    assert b"corrupt_gzip" in result.stderr
