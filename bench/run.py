"""Speed and peak memory against slogparse and a plain regex.

    python bench/run.py [--format authlog|syslog3164|syslog5424|combined|cef|leef|cloudtrail] [--slogparse DIR]

DIR is a checkout of https://github.com/cwccie/slogparse (it is not on PyPI).
Each case runs in its own process, so peak memory belongs to that case. Every
tool reads the same file line by line or batch by batch and keeps nothing. No
regex can read CloudTrail's nested JSON, so there Python's json module takes its
place, which has to load the whole file.
"""

import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).parent

HEADER = re.compile(r"(?:<(\d+)>)?(\w{3} [ \d]\d [\d:]{8}) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?: (.*)")
ADDRESS = r"(?P<ip>\S+) port (?P<port>\d+)"
MESSAGES = [
    re.compile(p)
    for p in (
        r"(?P<result>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>.*) from " + ADDRESS,
        r"(?P<result>Invalid user) (?P<user>.*) from " + ADDRESS,
        r"(?P<result>Connection closed by|Received disconnect from) (?:invalid user (?P<user>.*) )?" + ADDRESS,
        r"\s*(?P<user>\S+) : .*USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)",
        r"pam_unix\((?P<service>[^)]*)\): session (?P<result>\w+) for user (?P<user>[^\s(]+)",
    )
]


NEW_HEADER = re.compile(
    r"<(\d+)>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[[^ \]]+(?: [^ =\]]+=\"[^\"\\]*(?:\\.[^\"\\]*)*\")*\])+)(?: (.*))?"
)
ELEMENT = re.compile(r"\[([^ \]]+)((?: [^ =\]]+=\"[^\"\\]*(?:\\.[^\"\\]*)*\")*)\]")
PARAM = re.compile(r" ([^ =\]]+)=\"([^\"\\]*(?:\\.[^\"\\]*)*)\"")


def regex_dict_5424(line):
    header = NEW_HEADER.match(line)
    if not header:
        return None
    names = ("priority", "time", "host", "program", "pid", "msgid", "data", "message")
    fields = dict(zip(names, header.groups(), strict=True))
    if fields["data"] != "-":
        fields["data"] = {name: dict(PARAM.findall(params)) for name, params in ELEMENT.findall(fields["data"])}
    return with_message(fields)


ACCESS = re.compile(
    r'(?P<ip>\S+) (?P<ident>\S+) (?P<user>.*?) \[(?P<time>[^\]]+)\] "(?P<request>[^"\\]*(?:\\.[^"\\]*)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<referrer>[^"\\]*(?:\\.[^"\\]*)*)" "(?P<agent>[^"\\]*(?:\\.[^"\\]*)*)")?'
)
REQUEST = re.compile(r"(?P<method>\S+) (?P<path>[^? ]*)(?:\?(?P<query>\S*))? HTTP/(?P<version>\S+)")


def regex_dict_access(line):
    access = ACCESS.match(line)
    if not access:
        return None
    fields = access.groupdict()
    if request := REQUEST.fullmatch(fields["request"]):
        fields.update(request.groupdict())
    return fields


CEF = re.compile(r"(?:<(\d+)>)?(.*?)CEF:(\d+)" + r"\|([^|\\]*(?:\\.[^|\\]*)*)" * 6 + r"\|(.*)")
# The lookahead finds where the next key starts. No nesting, so no backtracking blow-up here.
CEF_PAIR = re.compile(r"([\w.\-\[\]]+)=([^=\\]*(?:\\.[^=\\]*)*)(?= [\w.\-\[\]]+=|$)")
CEF_ESCAPE = re.compile(r"\\([\\=nr])")


def regex_dict_cef(line):
    found = CEF.match(line)
    if not found:
        return None
    names = ("priority", "syslog", "cef", "vendor", "product", "version", "id", "name", "severity", "extension")
    fields = dict(zip(names, found.groups(), strict=True))
    pairs = CEF_PAIR.findall(fields.pop("extension"))
    fields.update((key, CEF_ESCAPE.sub(unescape, value) if "\\" in value else value) for key, value in pairs)
    return fields


LEEF = re.compile(r"(?:<(\d+)>)?(.*?)LEEF:(1\.0)" + r"\|([^|]*)" * 4 + r"\|(.*)")
LEEF_PAIR = re.compile(r"([^\t=]+)=([^\t]*)")


def regex_dict_leef(line):
    found = LEEF.match(line)
    if not found:
        return None
    names = ("priority", "syslog", "leef", "vendor", "product", "version", "id", "attributes")
    fields = dict(zip(names, found.groups(), strict=True))
    fields.update(LEEF_PAIR.findall(fields.pop("attributes")))
    return fields


def unescape(found):
    return {"n": "\n", "r": "\r"}.get(found[1], found[1])


def regex_dict(line):
    if " LEEF:" in line:
        return regex_dict_leef(line)
    if " CEF:" in line:
        return regex_dict_cef(line)
    if line[0].isdigit():
        return regex_dict_access(line)
    if line.startswith("1 ", line.find(">") + 1):
        return regex_dict_5424(line)
    header = HEADER.match(line)
    if not header:
        return None
    fields = dict(zip(("priority", "time", "host", "program", "pid", "message"), header.groups(), strict=True))
    return with_message(fields)


def with_message(fields):
    for pattern in MESSAGES:
        if found := pattern.match(fields["message"]):
            fields.update(found.groupdict())
            break
    return fields


def json_records(path):
    with open(path, encoding="utf8") as file:
        yield from json.load(file)["Records"]


def text_lines(path):
    with open(path, encoding="utf8") as file:
        for line in file:
            yield line.rstrip("\n")


def logsmelt_case(output, threads):
    import logsmelt

    def run(path, sink):
        events = 0
        for batch in logsmelt.parse_file(path, threads=threads):
            result = getattr(batch, output)()
            if output == "to_jsonl":
                sink.write(result)
                events += batch.line_count - len(batch.errors)
            else:
                events += len(result)
        return events

    return run


def regex_case(as_json):
    def run(path, sink):
        events = 0
        cloudtrail = path.endswith("cloudtrail.log")
        for line in json_records(path) if cloudtrail else text_lines(path):
            event = line if cloudtrail else regex_dict(line)
            if event is not None:
                events += 1
                if as_json:
                    sink.write(json.dumps(event).encode() + b"\n")
        return events

    return run


def slogparse_case():
    import logging

    from slogparse import LogParser

    logging.disable(logging.CRITICAL)
    parser = LogParser()

    def run(path, sink):
        events = 0
        for line in text_lines(path):
            event = parser.parse(line, ocsf=True)
            sink.write(json.dumps(event, default=str).encode() + b"\n")
            events += 1
        return events

    return run


CASES = {
    "logsmelt JSON lines, 1 thread": lambda: logsmelt_case("to_jsonl", 1),
    "logsmelt JSON lines, all threads": lambda: logsmelt_case("to_jsonl", None),
    "logsmelt Arrow, 1 thread": lambda: logsmelt_case("to_arrow", 1),
    "logsmelt Arrow, all threads": lambda: logsmelt_case("to_arrow", None),
    "logsmelt dicts": lambda: logsmelt_case("to_dicts", 1),
    "regex, dict (not OCSF)": lambda: regex_case(False),
    "regex, JSON lines (not OCSF)": lambda: regex_case(True),
    "slogparse, OCSF JSON lines": lambda: slogparse_case(),
}


def peak_memory() -> int:
    if sys.platform == "win32":
        import psutil

        return psutil.Process().memory_info().peak_wset
    import resource

    scale = 1 if sys.platform == "darwin" else 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale


def child(name, path, repeats):
    run = CASES[name]()
    ready = peak_memory()
    times = []
    for _ in range(repeats):
        with tempfile.TemporaryFile() as sink:
            begin = time.perf_counter()
            events = run(path, sink)
            times.append(time.perf_counter() - begin)
    print(json.dumps({"times": times, "events": events, "ready": ready, "peak": peak_memory()}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--slogparse", type=Path)
    parser.add_argument(
        "--format",
        choices=("authlog", "syslog3164", "syslog5424", "combined", "cef", "leef", "cloudtrail"),
        default="authlog",
    )
    parser.add_argument("--lines", type=int, default=600_000, help="for logsmelt; slower tools get fewer")
    parser.add_argument("--child", nargs=3, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        name, path, repeats = args.child
        return child(name, path, int(repeats))

    environment = dict(os.environ, PYTHONUTF8="1")
    if args.slogparse:
        environment["PYTHONPATH"] = str(args.slogparse)
    print(
        f"{args.format}: {platform.platform()}, {platform.processor()}, {os.cpu_count()} threads, "
        f"Python {platform.python_version()}\n"
    )
    print("| Case | Lines | Median lines/s | Slowest to fastest | Peak memory | Added by the work |")
    print("|---|--:|--:|--:|--:|--:|")
    with tempfile.TemporaryDirectory() as folder:
        for name in CASES:
            if name.startswith("slogparse") and not args.slogparse:
                continue
            # Enough lines for seconds of work each, without waiting minutes for the slow ones.
            share = 25 if name.startswith("slogparse") else 5 if name.startswith("regex") or "dicts" in name else 1
            count = args.lines // share
            path = Path(folder) / f"{count}-{args.format}.log"
            if not path.exists():
                subprocess.run([sys.executable, HERE / "make_log.py", path, str(count), args.format], check=True)
            command = [sys.executable, __file__, "--child", name, str(path), "5" if share < 25 else "3"]
            result = json.loads(subprocess.run(command, check=True, capture_output=True, env=environment).stdout)
            speeds = sorted(count / seconds for seconds in result["times"])
            assert result["events"] == count, (name, result["events"])
            label = name.replace("regex", "json module") if args.format == "cloudtrail" else name
            print(
                f"| {label} | {count:,} | {statistics.median(speeds):,.0f} | {speeds[0]:,.0f} to {speeds[-1]:,.0f} "
                f"| {result['peak'] / 1e6:.0f} MB | {(result['peak'] - result['ready']) / 1e6:.0f} MB |",
                flush=True,
            )


if __name__ == "__main__":
    main()
