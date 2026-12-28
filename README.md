# logsmelt

Turns security logs into [OCSF](https://schema.ocsf.io/1.10.0/) 1.10.0 events. The parser is written in Rust and used from Python. It assumes that whoever wrote the log may be attacking you.

**Status: early.** It reads Linux `auth.log`, general syslog, nginx and Apache access logs, CEF, LEEF and AWS CloudTrail. Most of that has only been tested on synthetic logs; see [Limitations](#limitations).

## Quickstart

Needs Python 3.11 or newer. There are wheels for Linux with glibc (x86-64, ARM64), macOS and Windows (x86-64). Elsewhere, pip builds it from source, which needs [Rust](https://rustup.rs) 1.88 or newer.

```console
$ pip install logsmelt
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

On Windows, install `tzdata` as well if you turn Polars rows into Python objects, for example with `.rows()`. Polars needs it for the time zone; logsmelt does not.

## Formats

| Format | Name | Status |
|---|---|---|
| Linux auth.log: sshd, PAM, sudo, su, login | `authlog` | Works |
| Syslog RFC 3164, with or without the `<PRI>` prefix | `syslog3164` | Works |
| Syslog RFC 5424, with structured data | `syslog5424` | Works |
| nginx and Apache access logs: combined and common | `combined` | Works |
| CEF, versions 0 and 1, with or without a syslog header | `cef` | Works |
| LEEF, versions 1.0 and 2.0, with or without a syslog header | `leef` | Works |
| AWS CloudTrail: log files as AWS stores them, or one record per line | `cloudtrail` | Works |

The format is detected if you do not name it. A file may mix them: an sshd line gets the same event whichever header it has. RFC 5424 structured data ends up in `unmapped.structured_data`, CEF keys without a place in OCSF in `unmapped.extension`, those of LEEF in `unmapped.attributes`, and those of CloudTrail in `unmapped.record`.

## What happens to each line

- **Understood:** an Authentication (3002), SSH Activity (4007), HTTP Activity (4002) or Network Activity (4001) event.
- **A CloudTrail record:** an API Activity (6003) event, or User Management (3007), Group Management (3006) or Authentication (3002) for IAM changes and console logins.
- **Valid header, unknown message:** a Base Event (0) holding the whole message. This includes most CEF and LEEF events that are not connections.
- **Not readable:** an error with the line number, a reason and the raw line. The run continues.

In a CloudTrail file, `line_number` counts records instead of lines. If the file ends too early, the last error is `cut_short` and the command exits with status 1.

The original line is always kept in `raw_data`, and fields OCSF has no place for are in `unmapped`. With `format="auto"`, input that is not clearly a known format is reported as `unknown`.

`metadata.event_code` says which message it was. sshd often writes two lines for one attempt, such as `Invalid user` and then `Failed password`, so filter on it before counting attempts.

## Hostile input

An SSH client picks its own user name, and the name can contain spaces. Someone logging in as `x from 10.0.0.1 port 22 ssh2` can make a simple parser report the wrong address. logsmelt reads the address from the end, where sshd writes it. If a line can be read in more than one way, it is marked `ambiguous_fields` in `unmapped.parse_warnings`, and values that cannot be trusted are left out.

Web clients choose the URL, the user name, the referrer and the user agent. nginx and Apache escape the quotes in them, and logsmelt relies on that to find where each field ends, then undoes the escapes. A user name is only what the client claimed: after a 401 it is marked `unverified_user`, but nginx also logs names it never checked.

CEF and LEEF are only recognised at the start of a message, so a user name like `CEF:0|...` cannot create an event. If a key occurs twice, neither value is used. `unescaped_equals` marks events from senders that may not escape their values; treat the fields of those with care.

LEEF has no escapes at all. If a sender puts a tab from user input into a value, the text after it can pose as another attribute. `unclear_separator` marks the events where that shows, but it does not always show.

CloudTrail records are JSON, where the same name can occur twice in an object. Programs disagree on which value counts, so logsmelt refuses such a record. Numbers are never rounded.

- No `unsafe` code and no regular expressions in the parser.
- Line length (64 KiB), JSON records (1 MiB), JSON nesting (32 levels), fields per event (10,000) and decompressed size (8 GiB) are limited. Change them with `Limits`.
- Control characters are escaped in JSON. Invalid UTF-8 is replaced in text, and the exact bytes are kept in `unmapped.raw_data_base64`.

Dicts and Arrow columns hold the original characters, so escape them before printing to a terminal.

## Speed

One laptop (Windows 11, Intel, 16 threads, Python 3.13), synthetic logs, lines per second, median of five runs (three for slogparse).

| Case | auth.log | RFC 3164 | RFC 5424 | Access log | CEF | LEEF | CloudTrail | Peak memory |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| logsmelt, Arrow, all threads | 1,057,000 | 1,319,000 | 904,000 | 970,000 | 666,000 | 615,000 | 166,000 | 61 MB |
| logsmelt, Arrow, 1 thread | 488,000 | 521,000 | 388,000 | 556,000 | 232,000 | 308,000 | 71,000 | 53 MB |
| logsmelt, JSON lines, all threads | 704,000 | 845,000 | 464,000 | 692,000 | 418,000 | 470,000 | 103,000 | 64 MB |
| logsmelt, JSON lines, 1 thread | 368,000 | 481,000 | 249,000 | 347,000 | 168,000 | 220,000 | 52,000 | 62 MB |
| logsmelt, dicts | 120,000 | 177,000 | 107,000 | 142,000 | 90,000 | 111,000 | 31,000 | 97 MB |
| Plain Python, dicts, not OCSF | 278,000 | 242,000 | 97,000 | 239,000 | 82,000 | 211,000 | 104,000 | 24 MB, CloudTrail 125 MB |
| Plain Python, JSON lines, not OCSF | 130,000 | 160,000 | 69,000 | 122,000 | 52,000 | 114,000 | 57,000 | 24 MB, CloudTrail 125 MB |
| [slogparse](https://github.com/cwccie/slogparse), OCSF JSON lines | 16,800 | 15,600 | 7,300 | cannot read it | 18,400 | 17,900 | cannot read it | 31 MB |

Plain Python means a regex, and for CloudTrail the `json` module, which loads the whole file: 20,000 records took 125 MB, and more records take more. A CloudTrail record is about 1.2 KB, ten times an auth.log line. JSON cases include writing the file. **Compare the rows, not the absolute numbers.** The laptop ran on battery and changed speed: the same tool has measured up to 4 times apart within one day. auth.log and access logs were measured a second time, because the speed changed in the middle of their first run.

**Where logsmelt loses:**

- **Dicts are slower than plain Python** for five of the seven formats: 1.4 to 2.3 times for logs, and 3.3 times for CloudTrail. The regex fills about ten fields and `json` only decodes, while logsmelt builds a full nested event. Prefer Arrow or JSON lines for large files.
- **CloudTrail on one thread is slightly slower than Python's `json` module** reading and writing the same records without converting them. With all threads it is 1.8 times faster.
- **It uses more memory** than a regex or slogparse, though the amount does not grow with the file.
- **JSON gains only 1.8 to 2.5 times from 16 threads**, because joining and writing the output is done by one.
- **CEF and LEEF have the smallest lead over slogparse**: 9 and 12 times on one thread, against 22 to 34 times for auth.log and syslog.

Run it yourself: `python bench/run.py --format cef --slogparse PATH_TO_CHECKOUT` (needs `psutil` on Windows).

## Limitations

- **Traditional syslog times have no year or zone.** logsmelt picks the latest year that is not in the future compared with the file's modified time, and assumes UTC. Each guess is listed in `unmapped.time_inferred`. If the log is in local time, pass `tz=`, or every event will be off by the difference. Copying a file can change its modified time, so pass `year=` for old logs.
- **Some lines have no time at all.** RFC 5424 allows `-`, and some devices send only a priority. These get the file's modified time, marked as `time` in `unmapped.time_inferred`.
- **General syslog messages are not interpreted.** Apart from sshd, PAM, sudo, su and login, each one becomes a Base Event with its header fields, structured data and message.
- **Syslog without `<PRI>` and with ISO times** (`/var/log/syslog` on current Debian and Ubuntu) has the same shape as many application logs. A file is detected if its first lines include some from `kernel`, `systemd[N]`, `CRON[N]` or `rsyslogd`. Otherwise, and for most single lines, pass `format="syslog3164"`. auth.log lines are still recognised by their program.
- **It reads files, not the network.** Messages with a byte count in front (RFC 6587 octet counting) and messages containing newlines are not supported.
- **Message wording** was taken from the source of OpenSSH 10.6, Linux-PAM, sudo and util-linux. The tests use synthetic lines. The only real logs tried so far are `auth.log` and `syslog` from one Ubuntu machine under WSL (66,187 lines, no errors), which had no sshd or sudo messages. The other formats have not met real logs. Other wording becomes a Base Event.
- **Access logs must use the default escaping.** With nginx's `escape=none`, or httpd before 2.0.46, a client can forge fields and no parser can tell.
- **Custom access log formats are not supported.** Fields after the user agent are kept as text in `unmapped.extra_fields`, so nginx's common `$http_x_forwarded_for` is not used as an address. Formats that start with the server name (`vhost_combined`) are not detected; if you name the format, the client is left in `unmapped.client_fields`.
- **Access logs sent through syslog** become Base Events, with the access line as the message.
- **CEF does not say what kind of event it holds.** Only clear connections get a class of their own (Network Activity). Logins, alerts and the rest become Base Events, with addresses and most other keys in `unmapped.extension`. There are no rules for single vendors.
- **CEF byte counts (`in`, `out`) are not mapped**, because it is unclear which direction each product means. Custom fields keep their CEF names: `cs1Label` and `cs1` are not joined.
- **The same holds for LEEF**, with most keys in `unmapped.attributes`. `isLoginEvent` does not make a login event, and `srcBytes` and `dstBytes` are not mapped.
- **LEEF needs its separators.** `#011`, which rsyslog writes for a tab, works. Attributes separated by spaces, as in text copied from a web page, stay together in one value, marked `unclear_separator`.
- **LEEF dates** must be epoch seconds or milliseconds, or come with a `devTimeFormat`, and use English month names. Otherwise the syslog time is used and the event is marked `unreadable_time`.
- **The LEEF rules** come from Juniper's edition of IBM's guide, because IBM's site refuses automated access.
- **CloudTrail: only log files and single records.** The output of `aws cloudtrail lookup-events`, events wrapped by EventBridge, and digest files are not supported.
- **CloudTrail's `AssumeRole`** and similar calls are API Activity events, not logins. Only `ConsoleLogin` is an Authentication event.
- **CloudTrail activities come from the first word of the call**, such as `Get` or `Delete`. Calls that start with another word have activity 99 and the full name in `activity_name`.
- **`su` and `login` from the shadow package** are recognised only through their PAM lines.
- **A root login on a terminal** gives `user.uid` 0 and no name, because `login` writes `ROOT LOGIN` for any account with that uid.
- **systemd-logind messages** stay Base Events. PAM reports the same sessions.
- **Severity is 0 (Unknown)** unless the line gives one: a syslog priority, a CEF severity or a LEEF `sev`. For CloudTrail it is always 1 (Informational). logsmelt does not score events.
- **Forking after using threads can hang.** With `multiprocessing`, use the `spawn` start method.
- **Free-threaded Python** is not supported.
- Two indirect dependencies of the Arrow library, `chrono` and `chrono-tz`, are flagged as unmaintained. Neither has a known vulnerability.

## Development

```console
$ pip install . --group dev
$ cargo test -p logsmelt-core
$ python -m pytest
$ cargo +nightly fuzz run forged_address    # Linux; also: line, syslog5424, combined, cef, leef, cloudtrail, message, reader, records
```

Golden events are checked with [ocsf-toolkit](https://github.com/ocsf/ocsf-toolkit/releases/tag/v0.9.0). Put it on your `PATH` or set `OCSF_TOOLKIT`; without it that test is skipped. After an intended change in output, run `python tests/test_golden.py` and review the diff.

After changing a Rust dependency, run `python tools/notices.py`.

[DESIGN.md](https://github.com/Kaushik2210/logsmelt/blob/main/DESIGN.md) explains the choices. Licensed under MIT or Apache-2.0, at your option. `THIRD-PARTY-LICENSES.txt` covers the Rust crates inside the wheels. The OCSF schema in `tests/schema` is Apache-2.0.
