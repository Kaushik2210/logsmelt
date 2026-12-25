# logsmelt

Turns security logs into [OCSF](https://schema.ocsf.io/1.10.0/) 1.10.0 events. The parser is written in Rust and used from Python. It assumes that whoever wrote the log may be attacking you.

**Status: early.** It reads Linux `auth.log`, general syslog, and nginx and Apache access logs so far, and is not on PyPI yet.

## Quickstart

Needs Python 3.11 or newer, and [Rust](https://rustup.rs) 1.88 or newer to build.

```console
$ pip install .
$ logsmelt parse /var/log/auth.log --out events.jsonl --errors errors.jsonl
```

```python
import logsmelt as ls

event = ls.parse("Dec 25 10:00:00 web1 sshd[7]: Failed password for root from 203.0.113.9 port 4711 ssh2")
event.ok         # True
event.to_dict()  # {"class_uid": 3002, "status": "Failure", "user": {"name": "root"}, ...}

for batch in ls.parse_file("auth.log.gz", tz="Europe/Berlin"):
    batch.to_jsonl()   # bytes, one event per line
    batch.to_dicts()
    batch.errors       # line_number, reason, message, raw
```

Arrow output goes straight into Polars or pyarrow:

```python
import polars as pl

frames = [pl.DataFrame(batch.to_arrow()) for batch in ls.parse_file("auth.log")]
pl.concat(frames).filter(pl.col("status") == "Failure").group_by("src_ip").len()
```

## Formats

| Format | Name | Status |
|---|---|---|
| Linux auth.log: sshd, PAM, sudo, su | `authlog` | Works |
| Syslog RFC 3164, with or without the `<PRI>` prefix | `syslog3164` | Works |
| Syslog RFC 5424, with structured data | `syslog5424` | Works |
| nginx and Apache access logs: combined and common | `combined` | Works |
| CEF | | Planned |
| LEEF | | Planned |
| AWS CloudTrail | | Planned |

The format is detected if you do not name it. A file may mix them: an sshd line gets the same event whichever header it has. RFC 5424 structured data ends up in `unmapped.structured_data`.

## What happens to each line

- **Understood:** an Authentication (3002), SSH Activity (4007) or HTTP Activity (4002) event.
- **Valid header, unknown message:** a Base Event (0) holding the whole message.
- **Not readable:** an error with the line number, a reason and the raw line. The run continues.

The original line is always kept in `raw_data`, and fields OCSF has no place for are in `unmapped`. With `format="auto"`, input that is not clearly a known format is reported as `unknown`.

`metadata.event_code` says which message it was. sshd often writes two lines for one attempt, such as `Invalid user` and then `Failed password`, so filter on it before counting attempts.

## Hostile input

An SSH client picks its own user name, and the name can contain spaces. Someone logging in as `x from 10.0.0.1 port 22 ssh2` can make a simple parser report the wrong address. logsmelt reads the address from the end, where sshd writes it. If a line can be read in more than one way, it is marked `ambiguous_fields` in `unmapped.parse_warnings`, and values that cannot be trusted are left out.

Web clients choose the URL, the user name, the referrer and the user agent. nginx and Apache escape the quotes in them, and logsmelt relies on that to find where each field ends, then undoes the escapes. A user name is only what the client claimed: after a 401 it is marked `unverified_user`, but nginx also logs names it never checked.

- No `unsafe` code and no regular expressions in the parser.
- Line length (64 KiB), key-value fields per line (1,024) and decompressed size (8 GiB) are limited. Change them with `Limits`.
- Control characters are escaped in JSON. Invalid UTF-8 is replaced in text, and the exact bytes are kept in `unmapped.raw_data_base64`.

Dicts and Arrow columns hold the original characters, so escape them before printing to a terminal.

## Speed

One laptop (Windows 11, Intel, 16 threads, Python 3.13), synthetic logs, lines per second, median of five runs (three for slogparse).

| Case | auth.log | RFC 3164 | RFC 5424 | Peak memory |
|---|--:|--:|--:|--:|
| logsmelt, Arrow, all threads | 1,261,000 | 1,836,000 | 1,267,000 | 51 MB |
| logsmelt, Arrow, 1 thread | 461,000 | 665,000 | 635,000 | 39 MB |
| logsmelt, JSON lines, all threads | 533,000 | 844,000 | 722,000 | 55 MB |
| logsmelt, JSON lines, 1 thread | 282,000 | 586,000 | 264,000 | 49 MB |
| logsmelt, dicts | 88,000 | 186,000 | 117,000 | 85 MB |
| Plain Python regex, dicts, not OCSF | 301,000 | 340,000 | 154,000 | 24 MB |
| Plain Python regex, JSON lines, not OCSF | 116,000 | 135,000 | 79,000 | 24 MB |
| [slogparse](https://github.com/cwccie/slogparse), OCSF JSON lines | 16,000 | 19,300 | 8,600 | 30 MB |

JSON cases include writing the file. **Treat these as rough:** the laptop changes speed as it heats up, and the same case can differ by a factor of two between runs.

**Where logsmelt loses:**

- **Dicts are slower than a plain regex**, by 1.3 to 3.4 times. The regex fills about ten fields and logsmelt builds a full nested event, but if ten fields are all you need, the regex is faster. Prefer Arrow or JSON lines for large files.
- **It uses more memory** than both, though the amount does not grow with the file.
- **JSON gains only 1.4 to 2.7 times from 16 threads**, because joining and writing the output is done by one.

Run it yourself: `python bench/run.py --format syslog5424 --slogparse PATH_TO_CHECKOUT` (needs `psutil` on Windows).

## Limitations

- **Traditional syslog times have no year or zone.** logsmelt picks the latest year that is not in the future compared with the file's modified time, and assumes UTC. Each guess is listed in `unmapped.time_inferred`. If the log is in local time, pass `tz=`, or every event will be off by the difference. Copying a file can change its modified time, so pass `year=` for old logs.
- **Some lines have no time at all.** RFC 5424 allows `-`, and some devices send only a priority. These get the file's modified time, marked as `time` in `unmapped.time_inferred`.
- **General syslog messages are not interpreted.** Apart from sshd, PAM, sudo and su, each one becomes a Base Event with its header fields, structured data and message.
- **Syslog without `<PRI>` and with ISO times is not detected**, because many applications log in the same shape. Pass `format="syslog3164"`. auth.log lines are still recognised by their program.
- **It reads files, not the network.** Messages with a byte count in front (RFC 6587 octet counting) and messages containing newlines are not supported.
- **Message wording** was taken from the source of OpenSSH 10.6, Linux-PAM, sudo and util-linux. Everything has been tested on synthetic lines only, not on real production logs. Other wording becomes a Base Event.
- **Access logs must use the default escaping.** With nginx's `escape=none`, or httpd before 2.0.46, a client can forge fields and no parser can tell.
- **Custom access log formats are not supported.** Fields after the user agent are kept as text in `unmapped.extra_fields`, so nginx's common `$http_x_forwarded_for` is not used as an address. Formats that start with the server name (`vhost_combined`) are not detected; if you name the format, the client is left in `unmapped.client_fields`.
- **Access logs sent through syslog** become Base Events, with the access line as the message.
- **`su` from the shadow package** is recognised only through its PAM lines.
- **Severity is 0 (Unknown)** unless the line starts with a syslog priority. logsmelt does not score events.
- **Forking after using threads can hang.** With `multiprocessing`, use the `spawn` start method.
- **Free-threaded Python** is not supported.
- Two indirect dependencies of the Arrow library, `chrono` and `chrono-tz`, are flagged as unmaintained. Neither has a known vulnerability.

## Development

```console
$ pip install . --group dev
$ cargo test -p logsmelt-core
$ python -m pytest
$ cargo +nightly fuzz run forged_address    # Linux; also: line, syslog5424, combined, message, reader
```

Golden events are checked with [ocsf-toolkit](https://github.com/ocsf/ocsf-toolkit/releases/tag/v0.9.0). Put it on your `PATH` or set `OCSF_TOOLKIT`; without it that test is skipped. After an intended change in output, run `python tests/test_golden.py` and review the diff.

[DESIGN.md](DESIGN.md) explains the choices. Licensed under MIT or Apache-2.0, at your option. The OCSF schema in `tests/schema` is Apache-2.0.
