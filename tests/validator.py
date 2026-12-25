"""Runs OCSF's own validator (ocsf-toolkit) offline, against the pinned schema."""

import gzip
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent
SCHEMA = ROOT / "schema" / "ocsf-1.10.0.json.gz"


def find_toolkit() -> str | None:
    if configured := os.environ.get("OCSF_TOOLKIT"):
        return configured
    if found := shutil.which("ocsf-toolkit"):
        return found
    local = (ROOT.parent / ".tools").glob("**/ocsf-toolkit*")
    return next((str(path) for path in local if path.is_file() and path.suffix in ("", ".exe")), None)


def validate(toolkit: str, events: list[dict], workdir: Path) -> dict[int, list[str]]:
    """Returns every error and warning, keyed by the event's position in the list."""
    schema, source, output = workdir / "schema.json", workdir / "in", workdir / "out"
    schema.write_bytes(gzip.decompress(SCHEMA.read_bytes()))
    source.mkdir()
    for index, event in enumerate(events):
        (source / f"{index:05}.json").write_text(json.dumps(event), encoding="utf8")
    command = [toolkit, "--schema", schema, "--events-dir", source, "--validate", "--output-dir", output]
    subprocess.run(command, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    reports = sorted((output / "reports").glob("*.json"))
    # Without this, a validator that did nothing would look like success.
    assert len(reports) == len(events)
    findings = {}
    for index, report in enumerate(reports):
        found = json.loads(report.read_text(encoding="utf8"))["validation"].get("findings", [])
        if found:
            findings[index] = [item["message"] for item in found]
    return findings
