"""Command line: logsmelt parse FILE --format auto --out events.jsonl"""

import argparse
import base64
import contextlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

from . import FORMATS, OCSF_VERSION, Limits, ParseError, __version__, parse_file

# Reasons that mean the end of the file was never reached.
INCOMPLETE = {"decompressed_too_large", "corrupt_gzip", "cut_short"}


def build_parser() -> argparse.ArgumentParser:
    defaults = Limits()
    parser = argparse.ArgumentParser(prog="logsmelt", description="Turn security logs into OCSF events.")
    parser.add_argument("--version", action="version", version=f"logsmelt {__version__} (OCSF {OCSF_VERSION})")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("parse", help="write a log file's events as JSON lines")
    command.add_argument("file", type=Path, help="plain or gzip log file")
    command.add_argument("--format", choices=("auto", *FORMATS), default="auto")
    command.add_argument("--out", type=Path, help="where to write events (default: standard output)")
    command.add_argument("--errors", type=Path, help="where to write lines that could not be parsed")
    command.add_argument("--year", type=int, help="year of timestamps without one (default: from file date)")
    command.add_argument("--tz", help="zone of timestamps without one, e.g. Europe/Berlin (default: UTC)")
    command.add_argument("--threads", type=int, help="number of threads (default: all)")
    command.add_argument("--max-line-bytes", type=int, default=defaults.max_line_bytes)
    command.add_argument("--max-record-bytes", type=int, default=defaults.max_record_bytes, help="longest JSON record")
    command.add_argument("--max-decompressed-bytes", type=int, default=defaults.max_decompressed_bytes)
    command.add_argument(
        "--max-fields", type=int, default=defaults.max_fields, help="most key-value fields in one line"
    )
    command.add_argument("--max-depth", type=int, default=defaults.max_depth, help="deepest nesting of JSON")
    return parser


def error_record(error: ParseError) -> dict[str, Any]:
    record: dict[str, Any] = {
        "line_number": error.line_number,
        "reason": error.reason,
        "message": error.message,
        "raw": error.raw.decode("utf-8", "replace"),
    }
    try:
        error.raw.decode()
    except UnicodeDecodeError:
        record["raw_base64"] = base64.b64encode(error.raw).decode()
    return record


def same_file(first: Path, second: Path) -> bool:
    return first.exists() and second.exists() and first.samefile(second)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    for option, target in (("--out", args.out), ("--errors", args.errors)):
        if target and same_file(args.file, target):
            parser.error(f"{option} would overwrite the input file")
    if args.out and args.out == args.errors:
        parser.error("--out and --errors must be different files")
    try:
        limits = Limits(
            max_line_bytes=args.max_line_bytes,
            max_record_bytes=args.max_record_bytes,
            max_decompressed_bytes=args.max_decompressed_bytes,
            max_fields=args.max_fields,
            max_depth=args.max_depth,
        )
        batches = parse_file(args.file, args.format, year=args.year, tz=args.tz, limits=limits, threads=args.threads)
    except (ValueError, OverflowError) as error:
        parser.error(str(error))
    except OSError as error:
        print(f"logsmelt: {error}", file=sys.stderr)
        return 1

    events = base_events = errors = blank = 0
    incomplete: ParseError | None = None
    try:
        with contextlib.ExitStack() as stack:
            out: BinaryIO = stack.enter_context(args.out.open("wb")) if args.out else sys.stdout.buffer
            error_out = stack.enter_context(args.errors.open("wb")) if args.errors else None
            for batch in batches:
                lines = batch.to_jsonl()
                out.write(lines)
                events += lines.count(b"\n")
                # The class is always the first field, and quotes in text are escaped.
                base_events += lines.count(b'{"class_uid":0,')
                blank += batch.blank_lines
                for failed in batch.errors:
                    errors += 1
                    if failed.reason in INCOMPLETE:
                        incomplete = failed
                    if error_out:
                        error_out.write(json.dumps(error_record(failed)).encode() + b"\n")
            out.flush()
    except OSError as error:
        print(f"logsmelt: {error}", file=sys.stderr)
        return 1

    print(
        f"logsmelt: {events} events ({base_events} base events), {errors} errors, {blank} blank lines",
        file=sys.stderr,
    )
    if errors and not args.errors:
        print("logsmelt: use --errors FILE to keep the lines that could not be parsed", file=sys.stderr)
    if incomplete:
        print(
            f"logsmelt: stopped at line or record {incomplete.line_number}: {incomplete.reason}: {incomplete.message}",
            file=sys.stderr,
        )
        return 1
    return 0
