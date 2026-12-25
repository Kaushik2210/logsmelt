"""Golden files: tests/golden/FORMAT/NAME.log must give NAME.jsonl and NAME.errors.jsonl.

After an intended change, run `python tests/test_golden.py` and review the diff.
"""

import json
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

import logsmelt as ls
import pytest
from logsmelt.cli import error_record
from validator import find_toolkit, validate

GOLDEN = Path(__file__).parent / "golden"
LOGS = sorted(GOLDEN.glob("*/*.log"))
# Lines without a year are read against this file date.
MODIFIED = datetime(2026, 12, 25, 12, tzinfo=UTC).timestamp()


def results(log: Path, workdir: Path) -> tuple[list[dict], list[dict]]:
    copy = workdir / log.name
    shutil.copy(log, copy)
    os.utime(copy, (MODIFIED, MODIFIED))
    batches = list(ls.parse_file(copy, format=log.parent.name))
    events = [event for batch in batches for event in batch.to_dicts()]
    return events, [error_record(error) for batch in batches for error in batch.errors]


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]


@pytest.mark.parametrize("log", LOGS, ids=lambda path: f"{path.parent.name}/{path.stem}")
def test_output_matches_the_golden_file(log, tmp_path):
    events, errors = results(log, tmp_path)
    assert events == load(log.with_suffix(".jsonl"))
    assert errors == load(log.with_suffix(".errors.jsonl"))


def test_every_golden_event_is_valid_ocsf(tmp_path):
    toolkit = find_toolkit()
    if toolkit is None:
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail("CI must run the OCSF validator")
        pytest.skip("ocsf-toolkit not found; the README says where to get it")
    events = [event for log in LOGS for event in load(log.with_suffix(".jsonl"))]
    assert len(events) > 40
    # One broken event at the end proves that the validator is really checking.
    broken = {**events[0], "time": "yesterday"}
    findings = validate(toolkit, [*events, broken], tmp_path)
    assert len(findings.pop(len(events))) == 1
    assert findings == {}


def update() -> None:
    import tempfile

    for log in LOGS:
        with tempfile.TemporaryDirectory() as workdir:
            events, errors = results(log, Path(workdir))
        for suffix, records in ((".jsonl", events), (".errors.jsonl", errors)):
            text = "".join(json.dumps(record, ensure_ascii=True) + "\n" for record in records)
            log.with_suffix(suffix).write_text(text, encoding="utf8", newline="\n")


if __name__ == "__main__":
    update()
