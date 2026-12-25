//! Combined and Common Log Format, written by nginx and Apache httpd.
//!
//! Fields are split on the text as written and unescaped afterwards. Both servers
//! escape every quote that a client sends, so an unescaped one is a real boundary.
use crate::event::{Class, Endpoint, Event, Status, User, has_control};
use crate::line::Line;
use crate::scan::{is_host_name, is_ip, is_number, port, token};
use crate::time::{EventTime, Stamp};
use crate::{Options, Reason};
use std::borrow::Cow;

/// `[10/Oct/2000:13:55:36 -0700]` without the brackets.
const TIME_LENGTH: usize = 26;

/// One request, unescaped.
#[derive(Debug, Clone, Default)]
pub struct Http<'a> {
    pub method: Option<&'a str>,
    pub version: Option<Cow<'a, str>>,
    pub url: Option<Url<'a>>,
    pub referrer: Option<Cow<'a, str>>,
    pub user_agent: Option<Cow<'a, str>>,
    /// The name the client gave. nginx logs it whether or not it checked it.
    pub user: Option<Cow<'a, str>>,
    /// 0 and 9 are nginx's way to say that there was no status.
    pub status: u16,
    pub body_length: i64,
    /// The line has no referrer and user agent fields: Common Log Format.
    pub common: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Url<'a> {
    /// The request target, unless it is only a path.
    pub full: Option<Cow<'a, str>>,
    pub scheme: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub port: Option<u16>,
    pub path: Option<Cow<'a, str>>,
    pub query: Option<Cow<'a, str>>,
}

/// The fields as written.
pub struct Access<'a> {
    client: &'a str,
    who: Option<Client<'a>>,
    time: &'a str,
    request: &'a str,
    status: &'a str,
    body_length: i64,
    /// Referrer and user agent.
    headers: Option<(&'a str, &'a str)>,
    extra: &'a str,
}

struct Client<'a> {
    host: &'a str,
    ident: &'a str,
    user: &'a str,
}

pub fn parse(text: &str) -> Result<Access<'_>, Reason> {
    split(text).ok_or(Reason::MissingFields)
}

fn split(text: &str) -> Option<Access<'_>> {
    // A user name may hold spaces, brackets and even a time, but not a bare quote.
    let (client, time, rest) = text.match_indices("] \"").find_map(|(at, _)| {
        let start = at.checked_sub(TIME_LENGTH)?.checked_sub(2)?;
        let time = text.get(start..at)?.strip_prefix(" [").filter(|time| Stamp::looks_like_clf(time))?;
        Some((text.get(..start)?, time, text.get(at.checked_add(2)?..)?))
    })?;
    let (request, rest) = quoted(rest)?;
    let (status, rest) = token(rest.strip_prefix(' ')?);
    let (size, rest) = token(rest);
    if status.len() != 3 || !is_number(status) {
        return None;
    }
    let body_length = match size {
        // httpd's %b writes "-" instead of 0.
        "-" => 0,
        size => is_number(size).then(|| size.parse().ok())??,
    };
    let (headers, extra) = match headers(rest) {
        Some((headers, extra)) => (Some(headers), extra),
        None => (None, rest),
    };
    let (host, ident_and_user) = client.split_once(' ')?;
    let (ident, user) = ident_and_user.split_once(' ')?;
    Some(Access {
        client,
        who: Client { host, ident, user }.if_clear(),
        time,
        request,
        status,
        body_length,
        headers,
        extra,
    })
}

/// `"referrer" "user agent"`, and whatever the configuration adds after them.
fn headers(text: &str) -> Option<((&str, &str), &str)> {
    let (referrer, rest) = quoted(text)?;
    let (agent, rest) = quoted(rest.strip_prefix(' ')?)?;
    let extra = if rest.is_empty() { rest } else { rest.strip_prefix(' ')? };
    Some(((referrer, agent), extra))
}

/// The inside of a quoted field and the text after it.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix('"')?;
    let mut bytes = text.bytes().enumerate();
    while let Some((at, byte)) = bytes.next() {
        match byte {
            b'"' => {
                let (inside, rest) = text.split_at_checked(at)?;
                return Some((inside, rest.strip_prefix('"')?));
            }
            b'\\' => {
                bytes.next();
            }
            _ => {}
        }
    }
    None
}

impl Client<'_> {
    /// None if this may be a format with a server name in front, such as
    /// `%v %h %l %u`. identd names never contain a space, so with one there, or an
    /// address in the wrong place, the fields are not what they seem.
    fn if_clear(self) -> Option<Self> {
        let host = is_ip(self.host) || is_host_name(self.host) || self.host == "unix:";
        let ident = self.ident == "-" || !(self.user.contains(' ') || is_ip(self.ident));
        (host && ident).then_some(self)
    }
}

impl<'a> Access<'a> {
    /// It is certain which part is the client and which the user.
    pub fn is_clear(&self) -> bool {
        self.who.is_some()
    }

    pub fn time(&self, options: &Options) -> Option<EventTime<'a>> {
        Stamp::clf(self.time)?.resolve(options)
    }

    pub fn event(self, line: &'a Line<'a>, time: EventTime<'a>) -> Event<'a> {
        let mut event = Event::new(line, time);
        let mut text = Unescaper::default();
        let mut http = Http {
            status: self.status.parse().unwrap_or(0),
            body_length: self.body_length,
            common: self.headers.is_none(),
            ..Http::default()
        };
        if let Some((method, target, version)) = request_line(self.request) {
            http.method = Some(method);
            http.url = Some(Url::parse(method, target, &mut text));
            http.version = version.map(|version| text.take(version));
        }
        if let Some((referrer, agent)) = self.headers {
            http.referrer = text.optional(referrer);
            http.user_agent = text.optional(agent);
        }
        match self.who {
            None => {
                event.warnings.ambiguous_fields = true;
                event.extra.push(("client_fields", self.client));
            }
            Some(Client { host, ident, user }) => {
                match host {
                    "-" => {}
                    "unix:" => event.extra.push(("client", host)),
                    _ if is_ip(host) => event.src = Endpoint { ip: Some(host), ..Endpoint::default() },
                    _ => event.src = Endpoint { hostname: Some(host), ..Endpoint::default() },
                }
                if ident != "-" {
                    event.extra.push(("ident", ident));
                }
                // httpd writes an empty name as two quotes.
                http.user = if user == "\"\"" { Some(Cow::Borrowed("")) } else { text.optional(user) };
            }
        }
        if !self.extra.is_empty() {
            event.extra.push(("extra_fields", self.extra));
        }

        event.class = Class::HttpActivity;
        event.activity_id = http.method.map_or(0, |method| activity(method).unwrap_or(99));
        event.code = "http_access";
        // Nothing in the line says which server wrote it.
        event.product = "web server";
        event.message = self.request;
        event.status_code = Some(self.status);
        event.status = match http.status {
            100..=399 => Some(Status::Success),
            400.. => Some(Status::Failure),
            _ => None,
        };
        event.warnings.unverified_user = http.status == 401 && http.user.is_some();
        event.warnings.undecoded_escape = text.failed;
        event.warnings.control_characters |= text.found_control;
        event.http = Some(Box::new(http));
        event
    }
}

impl<'a> Http<'a> {
    pub fn user(&self) -> User<'_> {
        User { name: self.user.as_deref(), uid: None }
    }

    /// The method, if OCSF has a number for it.
    pub fn known_method(&self) -> Option<&'a str> {
        self.method.filter(|method| activity(method).is_some())
    }

    /// The method, if OCSF does not know it.
    pub fn other_method(&self) -> Option<&'a str> {
        self.method.filter(|method| activity(method).is_none())
    }
}

/// Method, target and version. None if this is not an HTTP request at all.
fn request_line(text: &str) -> Option<(&str, &str, Option<&str>)> {
    let (method, rest) = text.split_once(' ')?;
    if method.is_empty() || !method.bytes().all(is_token_byte) {
        return None;
    }
    let versioned = rest.rsplit_once(' ').and_then(|(target, last)| Some((target, last.strip_prefix("HTTP/")?)));
    match versioned {
        Some(("", _)) => None,
        Some((target, version)) => Some((method, target, Some(version))),
        // HTTP/0.9 (RFC 1945 section 4.1).
        None => (method == "GET" && rest.starts_with('/')).then_some((method, rest, None)),
    }
}

/// RFC 9110 section 5.6.2.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

impl<'a> Url<'a> {
    /// The forms of RFC 9112 section 3.2. Percent-encoding is left alone, because
    /// undoing it would hide how the request was really written.
    fn parse(method: &str, target: &'a str, text: &mut Unescaper) -> Self {
        if method == "CONNECT"
            && let Some((hostname, port)) = authority(target)
        {
            return Self { full: Some(text.take(target)), hostname: Some(hostname), port, ..Self::default() };
        }
        if let Some((scheme, rest)) = target.split_once("://").filter(|(scheme, _)| is_scheme(scheme)) {
            let (server, rest) =
                rest.split_at_checked(rest.find(['/', '?', '#']).unwrap_or(rest.len())).unwrap_or_default();
            let server = server.rsplit_once('@').map_or(server, |(_, server)| server);
            let (hostname, port) = authority(server).unzip();
            let url = Self::path_and_query(rest, text);
            return Self { full: Some(text.take(target)), scheme: Some(scheme), hostname, port: port.flatten(), ..url };
        }
        Self::path_and_query(target, text)
    }

    fn path_and_query(target: &'a str, text: &mut Unescaper) -> Self {
        let (path, query) = target.split_once('?').map_or((target, None), |(path, query)| (path, Some(query)));
        Self {
            path: (!path.is_empty()).then(|| text.take(path)),
            query: query.map(|query| text.take(query)),
            ..Self::default()
        }
    }
}

fn is_scheme(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// `host`, `host:port` or `[address]:port`.
fn authority(text: &str) -> Option<(&str, Option<u16>)> {
    let (host, after) = match text.strip_prefix('[') {
        Some(rest) => rest.split_once(']').filter(|(host, _)| is_ip(host))?,
        None => {
            let (host, after) = text.split_at_checked(text.find(':').unwrap_or(text.len()))?;
            is_host_name(host).then_some((host, after))?
        }
    };
    match after {
        "" | ":" => Some((host, None)),
        _ => Some((host, Some(port(after.strip_prefix(':')?)?))),
    }
}

/// Undoes the escapes of both servers and remembers what went wrong.
#[derive(Default)]
struct Unescaper {
    failed: bool,
    found_control: bool,
}

impl Unescaper {
    fn optional<'a>(&mut self, text: &'a str) -> Option<Cow<'a, str>> {
        (text != "-").then(|| self.take(text))
    }

    /// Text that cannot be unescaped is returned as written.
    fn take<'a>(&mut self, text: &'a str) -> Cow<'a, str> {
        if !text.contains('\\') {
            return Cow::Borrowed(text);
        }
        match unescape(text.as_bytes()).and_then(|bytes| String::from_utf8(bytes).ok()) {
            Some(plain) => {
                self.found_control |= has_control(&plain);
                Cow::Owned(plain)
            }
            None => {
                self.failed = true;
                Cow::Borrowed(text)
            }
        }
    }
}

fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied();
    while let Some(byte) = bytes.next() {
        out.push(if byte != b'\\' {
            byte
        } else {
            match bytes.next()? {
                b'x' => hex(bytes.next()?)?.checked_mul(16)?.checked_add(hex(bytes.next()?)?)?,
                byte @ (b'"' | b'\\') => byte,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'b' => 0x08,
                b'v' => 0x0b,
                _ => return None,
            }
        });
    }
    Some(out)
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit).to_digit(16)?.try_into().ok()
}

/// OCSF's activity_id for each method. Methods are case-sensitive (RFC 9110 section 9.1).
fn activity(method: &str) -> Option<i64> {
    Some(match method {
        "GET" => 3,
        "POST" => 6,
        "HEAD" => 4,
        "CONNECT" => 1,
        "DELETE" => 2,
        "OPTIONS" => 5,
        "PUT" => 7,
        "TRACE" => 8,
        "PATCH" => 9,
        "ACL" => 10,
        "BASELINE-CONTROL" => 11,
        "BIND" => 12,
        "CHECKIN" => 13,
        "CHECKOUT" => 14,
        "COPY" => 15,
        "LABEL" => 16,
        "LINK" => 17,
        "LOCK" => 18,
        "MERGE" => 19,
        "MKACTIVITY" => 20,
        "MKCALENDAR" => 21,
        "MKCOL" => 22,
        "MKREDIRECTREF" => 23,
        "MKWORKSPACE" => 24,
        "MOVE" => 25,
        "ORDERPATCH" => 26,
        "PRI" => 27,
        "PROPFIND" => 28,
        "PROPPATCH" => 29,
        "QUERY" => 30,
        "REBIND" => 31,
        "REPORT" => 32,
        "SEARCH" => 33,
        "UNBIND" => 34,
        "UNCHECKOUT" => 35,
        "UNLINK" => 36,
        "UNLOCK" => 37,
        "UPDATE" => 38,
        "UPDATEREDIRECTREF" => 39,
        "VERSION-CONTROL" => 40,
        _ => return None,
    })
}
