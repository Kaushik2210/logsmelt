# Design: security logs to OCSF, Rust core, Python API

Status: phases 1 (auth.log), 2 (syslog), 3 (nginx and Apache), 4 (CEF) and 5 (LEEF) are built. Sections 1 to 6 are the plan from before phase 1, researched 2026-12-25.

## 1. Summary

- **Part of this already exists.** Tenzir turns sshd logs into OCSF today, and covers more sshd messages than our Phase 1 will. If you can run a pipeline engine on Linux or an Apple Silicon Mac, use it.
- **The gap that is left is narrow.** I found no tool that is a normal `pip install` library, works on Windows, runs inside your Python process, produces schema-valid OCSF, and reports every bad line. The two Python tools closest to this produce invalid OCSF or silently drop common lines.
- **Demand is unproven.** Those two Python tools have 0 GitHub stars each. That could mean poor tools or little interest.
- **Recommendation: go ahead**, with OCSF 1.10.0 pinned, a new name, and a stop rule after Phase 1 (section 10).

## 2. What exists today

Method labels: **[run]** I ran it here. **[src]** I read the source. **[doc]** the project's own claim, not checked.

### The two tools you named

| | slogparse | logparse-rs |
|---|---|---|
| Repo | [cwccie/slogparse](https://github.com/cwccie/slogparse) | [rmarnold/logparse_rs](https://github.com/rmarnold/logparse_rs) |
| Language | Pure Python | Rust + PyO3 |
| Formats | CEF, LEEF, syslog 3164 and 5424, Windows Event XML | CSV-style logs described by a JSON schema you supply (Palo Alto example) |
| Output | dict, JSON, YAML; optional OCSF 1.1.0 | dict, NDJSON. **No OCSF** |
| Install | README says `pip install slogparse`, but it is not on PyPI | README links PyPI, but it is not there either |
| Maintenance | 1 commit, 2026-02-22 | 26 commits, last push 2026-03-02 |

There is a second `logparse-rs` ([MuhammadAbdullah80](https://github.com/MuhammadAbdullah80/logparse-rs)). It is a command-line access log summariser with no Python API or OCSF, so I assumed you meant the first one.

**logparse-rs is not a competitor.** It solves a different problem.

**slogparse has serious defects:**

- **Invalid OCSF [run].** The official 1.10.0 validator reports 4 errors for an sshd syslog line and 9 for a CEF line. For example, `time` is a text string where OCSF requires an integer. It targets 1.1.0, so some errors may come from the version difference.
- **Real `auth.log` files fail [run].** It needs the `<38>` priority prefix, which files on disk normally lack. Without it, detection returns `unknown`.
- **sshd is not interpreted [src].** The user and source IP stay inside the message text.
- **One line can hang it [run].** Its CEF extension regex takes 0.48 s on 5,000 characters, 2.1 s on 10,000 and 9.0 s on 20,000. That is quadratic, so an attacker who controls a log field can stall the parser.

### Closer competitors I found

| Tool | What it covers | Why it does not close the gap |
|---|---|---|
| [Tenzir](https://github.com/tenzir/tenzir) 7.0.0, 774 stars, active | CEF, LEEF and syslog readers [src]. Its [library](https://github.com/tenzir/library) has an OpenSSH-to-OCSF package with hostile-input tests [src] | Pipeline engine with its own language. The wheel is 133 to 178 MB, for Linux and Apple Silicon only. Prebuilt packages include proprietary parts. Its Python README says "highly experimental". The library has no nginx, Apache or CloudTrail package |
| [ocsf-mapper](https://github.com/SauNu84/ocsf-parse) 0.4.4, 0 stars, last push 2026-06-04 | On PyPI. 43 mappings, including sshd, nginx, Apache, CEF, LEEF and CloudTrail | Pure Python, and drops lines silently (below) |
| [Vector VRL](https://github.com/vectordotdev/vrl), very active | Rust parsers for syslog, CEF, nginx, Apache and Linux auth | No built-in OCSF mapping. The Python binding, [pyvrl](https://github.com/crowdalert/pyvrl), has had no release since May 2024 |
| [nano](https://github.com/nano-rs/nano), 152 stars, active | Full SIEM using OCSF 1.10.0 | A server under AGPL-3.0, not a library |
| [goliath-normalize](https://github.com/arelove/goliath-siem), [limpid](https://github.com/naoto256/limpid), [ulpf](https://github.com/techlogist1/ulpf) | Rust normalizers with OCSF output | A Rust crate, a daemon and a binary. I found no Python API |
| [logs-to-ocsf](https://pypi.org/project/logs-to-ocsf/) 0.0.7 | Linux `secure`, `cron` and `messages` files | Last release 2022; its GitHub repo now returns 404 |

**ocsf-mapper is the closest match to your spec, so I tested its sshd pattern [run]:**

| Line shape | Result |
|---|---|
| `Failed password for root from ...` | matches |
| `Failed password for invalid user admin from ...` | **dropped** |
| `Invalid user admin from ...` | **dropped** |
| Process name `sshd-session` (newer OpenSSH) | **dropped** |
| ISO timestamp (Debian 12 rsyslog default) | **dropped** |
| `Accepted keyboard-interactive/pam for ...` | **dropped** |

- It matches 89 of the 100 lines in its own sshd sample file. Lines that do not match return `None`, and the streaming function skips them with no error [src].
- It also labels SSH as `auth_protocol_id: 7`, which means PAP in OCSF 1.10.0.

### Speed

| Tool | Result | Source |
|---|---|---|
| slogparse, dict output | 54,185 lines/s | [run] |
| slogparse, OCSF output | 7,796 lines/s | [run] |
| ocsf-mapper, sshd | 5,617 events/s | [doc], different machine |
| ocsf-mapper, CloudTrail | 6,084 events/s | [doc], different machine |

My runs: 20,000 synthetic RFC 3164 sshd lines, best of 3, one thread, Python 3.13, i7-1360P laptop on Windows 11. This is a first look, not the Phase 1 benchmark, and I did not measure memory. I did not benchmark Tenzir, VRL or logparse-rs.

## 3. Name

`logforge` is **not free**. [PyPI](https://pypi.org/project/logforge/) has a log *generator* with that name, and GitHub has an unrelated [log-forge/logforge](https://github.com/log-forge/logforge) with 303 stars. The crates.io name is free.

**Recommendation: `logsmelt`** (raw ore in, usable metal out). It returned 404 on PyPI and crates.io, and a GitHub repository search found nothing. `ocsfast` passed the same checks. I did not do a trademark search, and a name is only secured by publishing.

## 4. OCSF version: pin 1.10.0

- 1.10.0 is the latest stable release (2026-11-20, tag `1.10`, commit `2d209039d9c476ab76e83fb58b6f99374d40a994`). The main branch is already `1.11.0-dev`, which we do not use.
- Pinning matters: `account_change` (3001) was deprecated in 1.9.0 in favour of `user_management` (3007).
- Trade-off: some consumers may still expect an older version. I did not check which versions Amazon Security Lake or the SIEM vendors accept. Every event carries `metadata.version`, so the version is always visible.

**Validating the golden files:**

1. Keep a copy of the compiled 1.10.0 schema in the repo as a test fixture (4.8 MB, from `/1.10.0/export/v2/schema`). The older `/export/schema` endpoint refuses to export 1.10.0.
2. Validate offline in CI with [ocsf-toolkit](https://github.com/ocsf/ocsf-toolkit), OCSF's own validator (Apache-2.0, builds for all three systems). It is pre-1.0 and I have not tried it yet. If it does not work out, we write a small checker against the same schema.
3. Cross-check with the official web validator by hand, using synthetic events only. It accepted a hand-written sshd event with 0 errors, and correctly rejected one with a text `time`.

## 5. Architecture

```
crates/core     Pure Rust: limits, line framing, detection, parsers, OCSF mapping
crates/python   Thin PyO3 layer: dicts, JSON lines, Arrow
python/         Package, type stubs, CLI entry point
fuzz/           One cargo-fuzz target per parser, plus detection and gzip
tests/          Golden files, spec tests, hypothesis tests, schema fixture
```

File flow:

```
file -> gzip (size limit) -> framing (line limit) -> batches of raw records
     -> rayon: detect -> parse -> map -> batch of events + errors -> output
```

- **Framing is separate from parsing.** CloudTrail files hold one JSON object with a `Records` array, often on a single line. A purely line-based design would break in Phase 6.
- **Parsers borrow from the input** (`&[u8]`) and copy only to unescape a value or build output.
- **Bounded memory:** a fixed number of batches in flight, and output in input order.
- **The GIL is released** while parsing (`Python::detach` in current PyO3). It is needed again to build dicts, so **dict output will be the slowest path**. JSON lines and Arrow avoid most of that cost.
- **No memory-mapped files**, because that needs `unsafe`. We use buffered reads.

**Dependencies** (current versions checked today): pyo3 0.30.1, pyo3-arrow 0.21.0 and arrow-array 60.2.0 (their version requirements agree), rayon 1.12.0, memchr 2.8.4, jiff 1.1.1, serde_json 1.0.157, flate2 1.1.11, maturin 1.17.0.

**Python 3.11 and newer**, since current polars and pyarrow both need 3.11. One `abi3` wheel per platform covers all of those versions. PyO3's guide says `abi3` does not work with free-threaded Python, so those wheels would come later.

## 6. API

```python
import logsmelt as ls

ev = ls.parse(line, format="auto")      # never raises because of log content
ev.ok            # False if the line could not be parsed
ev.format        # "authlog", ... or "unknown"
ev.error         # None, or ParseError(line_number, reason, message, raw)
ev.to_dict()     # the OCSF event
ev.to_json()

for batch in ls.parse_file("auth.log.gz", format="auto", limits=ls.Limits()):
    batch.errors       # list of ParseError
    batch.to_dicts()
    batch.to_jsonl()   # bytes
    batch.to_arrow()   # read by polars and pyarrow
```

```
logsmelt parse auth.log --format auto --out events.jsonl --errors errors.jsonl
```

- **Bad input returns an error; misuse raises one.** A missing file or an unknown format name raises a normal Python exception.
- **Three outcomes per line**, so nothing disappears:
  1. Message understood: a specific OCSF class.
  2. Valid syslog, unknown message: an OCSF Base Event with the full message.
  3. Not parseable: a `ParseError` with line number, reason code and raw line.
- **Nothing is lost.** The original goes in `raw_data`, and fields without an OCSF home go in `unmapped`.
- **The CLI always prints counts** of events, base events and errors. Without `--errors`, it says how many lines failed.
- **Arrow uses one fixed set of columns** for every batch. `unmapped` is a JSON text column, because its keys differ per line.

**Auto-detection** checks each line's structure and returns `unknown` if no format, or more than one, fits. Syslog with an ISO time and no `<PRI>` looks like many application logs, so it needs rsyslog's exact time format and a program only a system log has (`kernel`, `systemd[N]`, `CRON[N]`, `rsyslogd`). In a file, most other lines must also have a host and a tag.

**Missing year and time zone.** Traditional syslog timestamps have neither, but OCSF requires an exact time. Proposed rule:

- The caller can pass `year=` and `tz=`.
- Otherwise we use the latest year that does not put the event in the future compared with the file's modified time, and assume UTC.
- Every inferred value is listed in `unmapped`, and the original text is kept in `metadata.original_time`. The choice is never silent.

## 7. Event class mapping

Class numbers and requirements were read from the 1.10.0 schema.

### Phase 1: auth.log

Message shapes come from the source of [OpenSSH](https://github.com/openssh/openssh-portable) (V_10_6_P2), [Linux-PAM](https://github.com/linux-pam/linux-pam) and [sudo](https://github.com/sudo-project/sudo), not from sample logs.

| Message | OCSF class | Activity | Status |
|---|---|---|---|
| sshd `Accepted ...` | Authentication 3002 | Logon (1) | Success |
| sshd `Failed ...`, `Invalid user ...`, too many attempts, `User ... not allowed` | Authentication 3002 | Logon (1) | Failure |
| sshd connection opened / closed / reset | SSH Activity 4007 | Open (1) / Close (2) / Reset (3) | not set |
| PAM session opened / closed | Authentication 3002 | Logon (1) / Logoff (2) | Success |
| PAM authentication failure | Authentication 3002 | Logon (1) | Failure |
| `sudo` command | Authentication 3002 | Account Switch (7), Substitute User (1) | Success or Failure |
| Anything else with a valid header | Base Event 0 | Unknown (0) | not set |

- **Checked:** one synthetic event for each of these passed the official 1.10.0 validator with 0 errors: failed logon, sudo, logoff, SSH close, Base Event and HTTP.
- **`su`** and `runuser` from util-linux are parsed. `su` from the shadow package is covered only through its PAM lines.
- **`login`** from util-linux gives Authentication 3002, Logon (1). `FAILED LOGIN N FROM PLACE` has the remote host or the terminal in the same place, so PLACE becomes `src_endpoint` only if it is an address or has a dot. Otherwise it is in `unmapped.login_from`. Its `DIALUP` line stays a Base Event, as a `LOGIN` line follows it.
- **`metadata.profiles` lists `host`** whenever an event has a `device`, because OCSF puts that field in the optional host profile. The validator warned about this in Phase 1.
- **sudo is not Process Activity (1007).** That class needs a process ID or UID for the command, and sudo's log line does not give one. The validator rejects the event without one, and we would have to invent it. The command goes in `unmapped`.
- **SSH has no protocol number in OCSF.** We use 99 (Other) with the text `SSH`.
- **Severity is 0 (Unknown)** when the line has no priority prefix. We do not score failures ourselves.
- **One line makes one event.** sshd writes both `Invalid user` and `Failed password for invalid user` for one attempt. Each event gets a `metadata.event_code` so users can avoid double counting.

### Phase 2: syslog RFC 3164 and RFC 5424

Both give a Base Event (0), unless the program is sshd, sudo, su, login or a PAM user: those messages go to the Phase 1 parser and get the same classes as in auth.log.

| Field | Goes to |
|---|---|
| Priority | `severity_id`, `metadata.log_facility`, `metadata.log_facility_id` |
| Timestamp | `time`, `timezone_offset`, `metadata.original_time` |
| HOSTNAME | `device.hostname`, or `device.ip` if it is an address |
| APP-NAME or TAG | `metadata.log_provider` |
| VERSION | `metadata.log_version` |
| PROCID | `unmapped.pid` if it is a number, else `unmapped.procid` |
| MSGID | `unmapped.msgid` |
| Structured data | `unmapped.structured_data`, as `{"id": {"name": "value"}}`; a repeated name becomes a list |
| MSG | `message`, without the byte order mark |

- **Structured data stays unmapped**, including the registered `origin` and `meta` elements. The sender chooses all of it, so an `origin ip` must not look like a source address we checked. One exception: `timeQuality tzKnown="0"` marks the time zone as inferred.
- **A line may have no time.** RFC 5424 lets a sender write `-`, and RFC 3164 section 4.3.2 tells relays what to do with a priority and nothing else: use the current time and treat the rest as content. We do the same with the reference time (the file's modified time), and `time_inferred` lists `time`.
- **Small rule breaks are read and flagged** as `nonstandard_header` when the meaning is clear: more than six decimals, over-long names, a repeated SD-ID, an unescaped `]`.
- **Broken structured data stays in the message** and is flagged as `malformed_structured_data`. Syslog may cut a message off anywhere (RFC 5424 section 6.1), so an error would lose good lines.
- **An unknown version is an error**, because RFC 5424 section 6.2.2 allows a new version to change the header.

**Detection:**

- RFC 5424 needs its complete header: priority, version 1, a valid time or `-`, and four more fields. The structured data may be broken, since truncation is common.
- RFC 3164 needs a priority, a time and a host. Without a priority, the time must be the traditional kind and a `tag:` must follow. `2026-12-25T10:00:00Z INFO server: started` looks like syslog, but is how many applications log, so it stays `unknown`. Pass `format="syslog3164"` for such files if they really are syslog.
- A file gets the format that most of its first 1,000 lines show. A later line that does not fit is checked for the other formats before it counts as an error, since collectors often mix both kinds. This applies only to `auto`; a named format is never swapped for another.

### Phase 3: nginx and Apache combined

Both servers write the same fields, so there is one format, `combined`. It also reads Common Log Format, which is the same without the last two fields. The field order comes from the documentation of [httpd](https://httpd.apache.org/docs/2.4/logs.html) and [nginx](https://nginx.org/en/docs/http/ngx_http_log_module.html), and the escaping from their source (httpd 2.4.72, nginx 1.31.11). Every line gives an HTTP Activity (4002) event.

| Field | Goes to |
|---|---|
| Client address or name | `src_endpoint.ip` or `src_endpoint.hostname`; `unix:` goes to `unmapped.client` |
| Identity (`%l`) | `unmapped.ident` |
| User | `actor.user.name` |
| Time | `time`, `timezone_offset`, `metadata.original_time` |
| Request line | `message` as written; method, URL and version in `http_request` |
| Status | `http_response.code`, `status_code`; 100 to 399 is Success, 400 and above is Failure |
| Size | `http_response.body_length`; httpd's `-` means 0 |
| Referer, User-Agent | `http_request.referrer`, `http_request.user_agent` |
| Anything after them | `unmapped.extra_fields`, as written |

- **The server is not named.** Nothing in the line says whether nginx or httpd wrote it, so `metadata.product.name` is `web server`.
- **Escapes are undone after splitting.** Both servers escape every quote a client sends, so an unescaped quote is a real boundary. They do not escape spaces or brackets in the user name. A user name can therefore hold a complete fake line, but not the quote that would make it count.
- **An escape that is not valid text is left as written** and flagged as `undecoded_escape`. Percent-encoding is never undone, because that would hide how the request was written.
- **A user name is only a claim.** httpd's documentation says not to trust it when the status is 401, so it is then flagged as `unverified_user`. nginx logs whatever name was sent, even where no login is required, and the line does not show that.
- **Unknown methods** get activity 99 with the method in `activity_name`. The validator rejects an `http_method` that is not in OCSF's list.
- **Something that is not HTTP**, such as a TLS handshake on a plain port, is still an event. It has the response but no method or URL, and activity 0.
- **nginx writes status `000` or `009`** when it sent none. The code is kept and no `status_id` is set.
- **A server name in front** (`%v:%p %h %l %u ...`, Debian's `vhost_combined`) makes it unclear which part is the client. Auto-detection says `unknown`. If the format is named, the event has no client or user, keeps them in `unmapped.client_fields` and is flagged as `ambiguous_fields`.

**ocsf-mapper has an nginx mapping, so I tested its pattern [run].** It does not match 13 of the 27 readable lines in our golden files, and its streaming function skips such lines without an error. Seven are httpd-only or Common Log Format, which it does not claim to read. The other six are lines nginx can write: TLS probes, empty requests, HTTP/0.9, extra fields, cut-off lines and any user name with a space. A client could use the last one to keep its requests out of the output.

### Phase 4: CEF

Read from [version 27](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf) of the standard (January 2024), the newest I could find. It covers CEF:0 and CEF:1. Any other version is an error.

**Which class.** CEF is a wrapper: the same header carries firewall logs, logins and alerts, and no field says which. There is one rule:

- **Network Activity (4001)** if the line names both ends (an address or host name each) and a port or IP protocol. The activity is 0 (Unknown), because CEF does not say whether the connection opened, closed or failed.
- **Base Event (0)** for everything else. OCSF gives a Base Event no endpoints, so addresses stay in `unmapped.extension`.

Rules per vendor, or rules that users add, would give logins and alerts their own class. Neither is built, because each needs that vendor's documentation or real samples.

| CEF | Goes to |
|---|---|
| Vendor, product, version | `metadata.product` |
| CEF version, message ID | `metadata.log_version`, `metadata.event_code` |
| Name | `message` |
| Severity | `severity_id`: Low, Medium, High and Very-High become Low, Medium, High and Critical. The original stays in `unmapped.severity` |
| `rt`, else `end`, else `start`, else the syslog time | `time` |
| `dvc`, `dvchost` | `device`; a different syslog host goes to `unmapped.syslog_host`, since it may be a relay |
| `suser`, `suid` | `actor.user` |
| `outcome`, `reason`, `cnt`, `externalId` | `status`, `status_detail`, `count`, `metadata.original_event_uid` |
| `act` | `action_id` and `action`, for plain words such as `allow`, `deny` and `drop`; otherwise 99 with the word. The original stays in `unmapped`, because "drop" and "reject" both become Denied |
| `src`, `shost`, `spt`, `dst`, `dhost`, `dpt`, `proto`, `app`, `deviceDirection` | Endpoints, `connection_info` and `app_protocol_name`, for Network Activity only |
| Every other key | `unmapped.extension`, under its own name |

- **`unmapped.extension` is an object of its own**, so a key called `parse_warnings` in the log cannot pose as one of our fields.
- **Only a message that starts with `CEF:` is CEF.** Anyone can get that text into the middle of a log line, for example as an SSH user name. [Vector](https://github.com/vectordotdev/vrl/blob/main/src/stdlib/parse_cef.rs) skips everything before the first `CEF:` [src], so there such a line can become a forged event.
- **A key that occurs twice is not trusted.** Both values are kept as a list, none is mapped, and the event is flagged as `ambiguous_fields`.
- **An unescaped `=`** is accepted where it cannot start a key, as in `request=https://x/?a=1&b=2`, and flagged as `unescaped_equals`. It suggests a sender that does not escape, and then text in one value can pose as another field. No parser can undo that.
- **`in` and `out` are not mapped.** The standard defines `in` as source to destination, which is OCSF's `bytes_out`. I expect many products to mean the opposite, so I left both as written instead of choosing.
- **Times:** all the formats in appendix A. Epoch values must be milliseconds as the standard says; seconds would give a date in 1970, so they are flagged as `unreadable_time` and the next time is used. American zone names have the meaning in RFC 2822. Others, such as IST, are ambiguous, so the zone counts as missing.
- **Syslog formats hand CEF over**, as they do for sshd messages. If the CEF is broken, the line stays a Base Event flagged as `malformed_cef`.

### Phase 5: LEEF

IBM owns LEEF, but its site refuses automated access. I read the edition that Juniper publishes for JSA, its version of QRadar: [event components](https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa-leef/topics/concept/jsa-leef-leef-event-components.html), [attributes](https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa-leef/topics/concept/jsa-leef-predefined-leef-event-attributes.html), [dates](https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa-leef/topics/concept/jsa-leef-custom-event-date-format.html) and [custom keys](https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa-leef/topics/concept/concept-jsa-leef-custom-event-keys.html). It covers versions 1.0 and 2.0. I could not compare it with IBM's own text.

**Which class.** The same rule as for CEF, in the same code: Network Activity for two addresses and a port or protocol, otherwise a Base Event. `isLoginEvent=true` does not make an Authentication event, because the guide only says that such an event is "related to" a login.

| LEEF | Goes to |
|---|---|
| Vendor, product, version | `metadata.product` |
| LEEF version | `metadata.log_version` |
| Event ID | `metadata.event_code`, and `message`, since LEEF has no name for an event |
| `sev` | `severity_id`, with CEF's bands: 1 to 3 Low, up to 6 Medium, up to 8 High, up to 10 Critical. The guide only says that 10 is the highest |
| `devTime` with `devTimeFormat`, else the syslog time | `time` |
| `usrName` | `actor.user.name` |
| `src`, `srcPort`, `dst`, `dstPort`, `proto` | Endpoints and `connection_info`, for Network Activity only |
| Every other key, plus `sev` and `devTimeFormat` | `unmapped.attributes`, under its own name |

- **There are no escapes.** The guide tells senders to keep separators out of values. A part without a key can only belong to the value before it, so it is joined to that value and the event is flagged as `unclear_separator`. If a value holds a separator followed by `src=...`, no parser can tell. When the real `src` is there too, the key occurs twice and neither is used.
- **rsyslog turns tabs into `#011`** [unless told otherwise](https://docs.rsyslog.com/doc/rainerscript/global.html), and tabs are what separates LEEF 1.0 attributes. If the line has no real tab, `#011` counts as one and the event is flagged as `unclear_separator`.
- **Attributes separated by spaces are not split**, because values may hold spaces too. The event is flagged the same way.
- **Dates use Java's [SimpleDateFormat](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/text/SimpleDateFormat.html) letters**, with English names. What would need a guess is flagged as `unreadable_time` instead: a 12-hour clock without AM or PM, week years, days of the year, or a one-letter number that runs into the next one (`dHHmmss`). Two differences from Java: `.SSSSSS` is read as microseconds, where Java would add up to 999,999 milliseconds, and an unquoted `T` is accepted. I compared the reader with Java 25 on 40,000 generated dates [run]. None came out differently. 261 were refused for a one-letter number, and 670 with a lower-case `z` for UTC were read although Java refuses them.
- **`srcBytes` and `dstBytes` are not mapped.** The guide describes them as "from the event source" and "to the event destination", which is the same direction.
- **The guide's RFC 5424 header stops after the host.** Such lines are read, for CEF too, and flagged as `nonstandard_header`.

### Phase 6: AWS CloudTrail

Read from AWS's user guide: [record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html), [console sign-ins](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html), [log file examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html) and [Insights](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-insights-fields-trails.html). OCSF publishes [a mapping of its own](https://github.com/ocsf/examples/tree/main/mappings/markdown/AWS/v1.5.0/CloudTrail) for schema 1.5.0. This one follows it, moved to 1.10.0, except where noted.

| Record | Class |
|---|---|
| `ConsoleLogin` from `signin.amazonaws.com` | Authentication (3002) |
| IAM calls that change a named user | User Management (3007) |
| IAM calls that change a group | Group Management (3006) |
| Every other call | API Activity (6003) |
| Insights events, or a call without a source address | Base Event (0) |

| CloudTrail | Goes to |
|---|---|
| `eventTime`, `eventID`, `sharedEventID` | `time`, `metadata.uid`, `metadata.correlation_uid` |
| `eventName`, `eventSource`, `apiVersion` | `api.operation`, `api.service.name`, `api.version` |
| `requestID`, `requestParameters`, `responseElements` | `api.request`, `api.response` |
| `errorCode`, `errorMessage` | `status_code`, `status_detail`, and `status` Failure |
| `userIdentity` | `actor`: user, session, role, application and identity provider |
| `sourceIPAddress` | `src_endpoint`: an address, the host name of an AWS service, or a plain name such as `AWS Internal` |
| `awsRegion`, `recipientAccountId` | `cloud` |
| `resources` | `resources`, if every one of them has an ARN |
| Every other key | `unmapped.record`, under its own name and place |

- **The activity comes from the first word of the name**: `GetObject` is Read, `DeleteUser` is Delete. OCSF's mapping looks for such words anywhere in the name, where a later word can win. A first word that is not clear gives activity 99 with the name.
- **Only `AwsApiCall` records without an error count as Success.** Service events are not requests, so they get no status.
- **An IAM call without a user name** changes the caller for a few calls, such as `ChangePassword` and `CreateAccessKey`. The caller is then the user. For other calls the record stays API Activity.
- **`AssumeRole` and the other STS calls stay API Activity.** OCSF's mapping calls them Authentication. I kept the general class, because they hand out credentials for a role and AWS records them as ordinary calls.
- **`HIDDEN_DUE_TO_SECURITY_REASONS` is not a user name.** AWS writes it when the name typed at the console does not exist. It stays in `unmapped`.
- **Another major version is an error.** AWS adds fields within a major version and recommends "an equal-to comparison on the major version number".

**JSON.** The reader is our own. `serde_json`, the usual choice, silently keeps one of two values with the same name, rounds long numbers by default, and has a fixed depth limit.

- **A name that occurs twice in one object is an error**, because programs disagree on which value counts. An attacker could show one address to us and another to the next tool.
- **Numbers are never rounded.** Those that other programs cannot hold are written as text.
- **Half a surrogate pair** (`\ud83d`) is not a character. The string stays as written and is flagged as `undecoded_escape`.
- **No recursion**, so a deep record cannot overflow the stack, whatever the limit.
- The fuzz target compares it with `serde_json`: both must agree on what is valid and on what it means.

**Files.** The records of `{"Records":[...]}` are cut out while streaming, so memory does not grow with the file. Several such files after each other work, as `zcat` produces them, and so does one record per line. `line_number` is then the place of the record. Text that does not belong is reported as an error, not skipped, and a file that ends inside the list gives `cut_short`.

## 8. Security

| Threat | Defence |
|---|---|
| Crashes | Lints that ban `unwrap`, `expect`, `panic!` and unchecked indexing in the core, plus fuzzing |
| Memory unsafety | `forbid(unsafe_code)` in the core and no hand-written `unsafe` in the Python layer. PyO3 and other dependencies do use `unsafe` internally |
| Slow regex | No regex in the parsers; hand-written scanners with linear-time tests |
| Huge input, gzip bombs | Limits below, enforced while streaming |
| Invalid UTF-8 | Text fields use replacement characters, and the exact bytes are kept as base64 in `unmapped` |
| Newlines and control characters | Always escaped in JSON output |
| Forged fields | See below |
| Vulnerable dependencies | `cargo audit` and `cargo deny` in CI |

**Forged fields.** An attacker chooses the SSH username, and it can contain spaces. A username of `x from 10.0.0.1 port 22 ssh2` could make a simple parser report the wrong source IP. We will read the address from the end of the message, where sshd writes it, and flag the event if more than one reading is possible. This gets its own tests and fuzz target.

Phase 1 found two more ways in. A directory name containing ` ; USER=nobody ; COMMAND=/bin/true` adds fields to sudo's line, so the target user is then reported as `unknown`. A client that changes its user name mid-login is quoted in full in sshd's `Disconnecting` line, so an address there is dropped if there are two candidates.

**Default limits** (all configurable; going over one gives a structured error):

| Limit | Default | Reason |
|---|---|---|
| Line length | 64 KiB | RFC 5424 says receivers should accept at least 2,048 bytes |
| JSON record | 1 MiB | AWS limits events to 256 KB from version 1.05, and to 1 MB in event data stores |
| Nesting depth of JSON | 32 | My judgement |
| Fields per event | 10,000 | My judgement. Counts JSON names at every depth, and structured data parameters. It was 1,024 until Phase 6, but AWS responses that list many resources hold thousands of names |
| Decompressed size | 8 GiB | My judgement; memory stays bounded anyway |

## 9. Testing and benchmarks

- **Spec tests** name the RFC section or source file they come from.
- **Golden files**: synthetic input with expected OCSF, all schema-validated.
- **Property tests** (hypothesis): never crashes, every input line is accounted for, `raw_data` matches the input, and one-line and file parsing agree.
- **Fuzzing runs on Linux** (CI, plus Ubuntu under WSL here). cargo-fuzz needs nightly Rust, and its docs disagree on Windows: the README says it is unsupported, the book says it works.
- **Benchmark**: lines/s and peak memory for dict, JSON lines and Arrow, on 1 and all threads, against slogparse and a plain Python regex, or the `json` module for CloudTrail. slogparse gets lines with a priority prefix, since it cannot read the others. The README will report where we lose.

## 10. Risks and stop rule

| Risk | Response |
|---|---|
| Tenzir ships a small, embeddable, cross-platform library | Check again at the start of each phase. This is the biggest risk. Phase 6 check (2026-12-28): not yet, 7.0.0 is still the newest, at 133 to 178 MB with no Windows build |
| Nobody needs it | Show Phase 1 to a few SOC analysts before building Phase 2 |
| Dict output is not much faster than Python | Measure it in Phase 1; recommend JSON lines or Arrow in the docs |
| OCSF changes often | One pinned version, upgraded on purpose with a golden file diff |
| sshd wording differs by version and distribution | Unknown wording becomes a Base Event, never a lost line |
| LEEF was read from Juniper's edition | IBM's site refused automated access (403). Compare the two before relying on a detail |

**Stop rule.** After Phase 1, stop or rethink if single-thread JSON lines output is less than **10 times** slogparse's OCSF speed on the same lines, or if any golden event fails schema validation. The 10x figure is my proposal.

**Phase 1 result:** passed. JSON lines on one thread ran at 23 and 34 times slogparse's speed in two runs, and all golden events validate with no errors or warnings.

**After Phase 6:** auth.log, which the rule was made for, still passes, and all golden events validate. JSON lines on one thread ran at 22 (auth.log), 31 (RFC 3164), 34 (RFC 5424), 9 (CEF) and 12 (LEEF) times slogparse's speed. CEF is just under 10 times this time. That is not a slowdown of ours: the Phase 5 build and this one read CEF equally fast when run in turns, and auth.log showed no clear difference either. The laptop ran on battery, and its speed changed by up to 4 times during the day. slogparse cannot read CloudTrail. Against Python's `json` module, which only decodes and encodes, one thread is slightly slower.

**After Phase 5:** still passed. JSON lines on one thread ran at 28 (auth.log), 38 (RFC 3164), 34 (RFC 5424), 13 (CEF) and 14 (LEEF) times slogparse's speed. slogparse cannot read access logs. All golden events validate. After Phase 4 I reported 25 times for CEF. That was too high, because slogparse ran unusually slowly in that session. The Phase 4 build and this one read CEF at the same speed when run in turns.

**Phase 2 result:** the same test passes for both syslog formats, at 30 and 31 times. auth.log measured 18 times on the same day.

## 11. Decisions made

All three were approved as recommended: go ahead, `logsmelt`, infer and flag. The questions as they were asked:

1. **Go ahead**, given that Tenzir already covers sshd for Linux and Mac pipeline users? I recommend yes.
2. **Name:** `logsmelt`?
3. **Missing year and time zone:** infer and flag as in section 6, or return an error unless the caller supplies them? I recommend infer and flag.

## 12. Main sources

- OCSF: [schema 1.10.0](https://schema.ocsf.io/1.10.0/), [changelog](https://github.com/ocsf/ocsf-schema/blob/main/CHANGELOG.md), [server routes](https://github.com/ocsf/ocsf-server/blob/main/lib/schema_web/router.ex)
- Syslog: [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164.txt), [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424.txt), [RFC 6587](https://www.rfc-editor.org/rfc/rfc6587.txt), [Debian 12 rsyslog timestamp change](https://www.debian.org/releases/bookworm/amd64/release-notes/ch-information.en.html)
- Web logs: [Apache mod_log_config](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html), [nginx log module](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [CEF version 27](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf) (January 2024)
- LEEF: Juniper's edition of the guide and Java's date letters, linked in section 7
- CloudTrail: AWS's guide and OCSF's mapping, linked in section 7, and [limits](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/WhatIsCloudTrail-Limits.html)
- Tooling: [PyO3 parallelism](https://pyo3.rs/v0.30.1/parallelism.html), [PyO3 free-threading](https://pyo3.rs/v0.30.1/free-threading.html), [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), [Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz/setup.html)
