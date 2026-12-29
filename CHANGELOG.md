# Changelog

Versions follow [Semantic Versioning](https://semver.org). Before 1.0, a minor version may change the output or the API.

## 0.1.0 - 2026-12-29

First release.

- Parses Linux auth.log (sshd, PAM, sudo, su, login), syslog RFC 3164 and 5424, nginx and Apache access logs, CEF, LEEF and AWS CloudTrail into OCSF 1.10.0 events.
- `parse` for one line and `parse_file` for plain or gzip files, in batches with bounded memory.
- Output as dicts, JSON lines or Arrow, and a command line: `logsmelt parse FILE --out events.jsonl`.
- Lines that cannot be read become errors with a line number, a reason and the raw line. The run continues.
- Limits on line length, nesting, field count and decompressed size.
- Wheels for Python 3.11 and newer on Linux (x86-64, ARM64), macOS and Windows (x86-64).

Known gaps are listed under Limitations in the README. Most formats have only been tested on synthetic logs.
