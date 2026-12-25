//! Timestamps. Whatever the line does not say is filled in by a fixed rule and
//! recorded in [`Inferred`], so a guess is never silent.
use crate::Options;
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{Offset, TimeZone};

const DAY_MS: i64 = 86_400_000;

/// Zone for timestamps that do not carry one.
#[derive(Debug, Clone)]
pub enum Zone {
    /// Nothing is known, so UTC is used and the event says so.
    AssumedUtc,
    Given(TimeZone),
}

impl Zone {
    /// Accepts an IANA name such as `Asia/Kolkata`, or an offset such as `+05:30`.
    pub fn parse(name: &str) -> Option<Self> {
        let zone = match name.as_bytes().first()? {
            b'+' | b'-' => TimeZone::fixed(offset(name)?),
            _ => TimeZone::get(name).ok()?,
        };
        Some(Zone::Given(zone))
    }
}

/// Which parts of the time were not in the log line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inferred {
    /// There was no time at all, so the reference was used.
    pub time: bool,
    pub year: bool,
    pub timezone: bool,
    /// The clock showed this time twice, or never. The usual reading was used.
    pub dst: bool,
    /// Second 60 was read as 59.
    pub leap_second: bool,
}

impl Inferred {
    pub fn names(self) -> impl Iterator<Item = &'static str> + Clone {
        [
            self.time.then_some("time"),
            self.year.then_some("year"),
            self.timezone.then_some("timezone"),
            self.dst.then_some("dst"),
            self.leap_second.then_some("leap_second"),
        ]
        .into_iter()
        .flatten()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EventTime<'a> {
    pub epoch_ms: i64,
    pub offset_minutes: Option<i32>,
    /// The time as written, if there was one.
    pub original: Option<&'a str>,
    pub inferred: Inferred,
}

impl EventTime<'_> {
    /// For lines that say nothing about when they were written.
    pub fn missing(options: &Options) -> Self {
        let inferred = Inferred { time: true, ..Inferred::default() };
        Self { epoch_ms: options.reference_ms, offset_minutes: None, original: None, inferred }
    }
}

/// A timestamp as written, with every field already checked to be a number.
#[derive(Debug, Clone, Copy)]
pub struct Stamp<'a> {
    original: &'a str,
    year: Option<i16>,
    month: i8,
    day: i8,
    hour: i8,
    minute: i8,
    second: i8,
    nanos: i32,
    offset: Option<Offset>,
}

impl<'a> Stamp<'a> {
    pub fn take(text: &'a str) -> Option<(Self, &'a str)> {
        if text.as_bytes().first()?.is_ascii_digit() { Self::iso(text) } else { Self::bsd(text) }
    }

    pub fn original(&self) -> &'a str {
        self.original
    }

    pub fn has_zone(&self) -> bool {
        self.offset.is_some()
    }

    /// RFC 5424 section 6.2.3: no leap seconds, at most six decimals, and a colon
    /// in the offset. `iso` accepts a little more.
    pub fn is_rfc5424(&self) -> bool {
        let decimals =
            self.original.split_once('.').map_or(0, |(_, rest)| rest.bytes().take_while(u8::is_ascii_digit).count());
        let colon = self.original.ends_with('Z') || self.original.as_bytes().iter().rev().nth(2) == Some(&b':');
        self.second < 60 && decimals <= 6 && colon
    }

    /// Only used to choose the better error message.
    pub fn looks_like_one(text: &str) -> bool {
        let bytes = text.as_bytes();
        let iso = matches!(bytes.get(..5), Some([a, b, c, d, b'-'])
            if [a, b, c, d].iter().all(|x| x.is_ascii_digit()));
        let bsd = bytes.get(3) == Some(&b' ') && bytes.get(9) == Some(&b':') && bytes.get(12) == Some(&b':');
        iso || bsd
    }

    /// `Dec 25 10:00:00`, `Dec  5 10:00:00`
    fn bsd(text: &'a str) -> Option<(Self, &'a str)> {
        let (original, rest) = text.split_at_checked(15)?;
        let bytes = original.as_bytes();
        let month = month(bytes.get(..3)?)?;
        let day = match bytes.get(3..6)? {
            [b' ', b' ', d] => digits(&[*d])?,
            [b' ', d, e] => digits(&[*d, *e])?,
            _ => return None,
        };
        if bytes.get(6) != Some(&b' ') {
            return None;
        }
        let (hour, minute, second) = clock(bytes.get(7..15)?)?;
        Some((
            Self {
                original,
                year: None,
                month,
                day: day.try_into().ok()?,
                hour,
                minute,
                second,
                nanos: 0,
                offset: None,
            },
            rest,
        ))
    }

    /// CEF's `MMM dd [yyyy] HH:mm:ss[.SSS] [zzz]`.
    pub fn cef(original: &'a str) -> Option<Self> {
        let mut words = original.split_ascii_whitespace();
        let month = month(words.next()?.as_bytes())?;
        let day = words.next().filter(|day| day.len() <= 2)?;
        let mut time = words.next()?;
        let mut year = None;
        if time.len() == 4 {
            year = Some(digits(time.as_bytes())?.try_into().ok()?);
            time = words.next()?;
        }
        let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
        let (hour, minute, second) = clock(time.as_bytes())?;
        let offset = match words.next() {
            None => None,
            Some(zone) => named_zone(zone)?,
        };
        words.next().is_none().then_some(Self {
            original,
            year,
            month,
            day: digits(day.as_bytes())?.try_into().ok()?,
            hour,
            minute,
            second,
            nanos: fraction_nanos(fraction)?,
            offset,
        })
    }

    /// Whether `clf` applies: the length and separators are right.
    pub fn looks_like_clf(text: &str) -> bool {
        matches!(text.as_bytes(), [_, _, b'/', _, _, _, b'/', _, _, _, _, b':', _, _, b':', _, _, b':', _, _, b' ', b'+' | b'-', zone @ ..]
            if zone.len() == 4)
    }

    /// httpd's %t and nginx's $time_local: `10/Oct/2000:13:55:36 -0700`
    pub fn clf(original: &'a str) -> Option<Self> {
        let bytes = original.as_bytes();
        let (hour, minute, second) = clock(bytes.get(12..20)?)?;
        Some(Self {
            original,
            year: Some(digits(bytes.get(7..11)?)?.try_into().ok()?),
            month: month(bytes.get(3..6)?)?,
            day: digits(bytes.get(..2)?)?.try_into().ok()?,
            hour,
            minute,
            second,
            nanos: 0,
            offset: Some(offset(original.get(21..)?)?),
        })
    }

    /// RFC 3339: `2026-12-25T10:00:00.123456+05:30`
    fn iso(text: &'a str) -> Option<(Self, &'a str)> {
        let original = text.split(' ').next()?;
        let rest = text.get(original.len()..)?;
        let bytes = original.as_bytes();
        let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2, b'T'] = bytes.get(..11)? else {
            return None;
        };
        let (hour, minute, second) = clock(bytes.get(11..19)?)?;
        let mut tail = original.get(19..)?;
        let mut nanos = 0;
        if let Some(fraction) = tail.strip_prefix('.') {
            let zone = fraction.find(|c: char| !c.is_ascii_digit())?;
            let (number, after) = fraction.split_at_checked(zone)?;
            nanos = fraction_nanos(number)?;
            tail = after;
        }
        Some((
            Self {
                original,
                year: Some(digits(&[*y1, *y2, *y3, *y4])?.try_into().ok()?),
                month: digits(&[*m1, *m2])?.try_into().ok()?,
                day: digits(&[*d1, *d2])?.try_into().ok()?,
                hour,
                minute,
                second,
                nanos,
                offset: Some(if tail == "Z" { Offset::UTC } else { offset(tail)? }),
            },
            rest,
        ))
    }

    pub fn resolve(&self, options: &Options) -> Option<EventTime<'a>> {
        let mut inferred = Inferred { leap_second: self.second == 60, ..Inferred::default() };
        if let Some(year) = self.year.or(options.year) {
            let (at, offset) = self.in_zone(year, &options.zone, &mut inferred)?;
            return Some(self.finish(at, offset, inferred));
        }
        // The newest year that does not put the event after the reference. One day
        // of slack, because the unknown zone may be ahead of UTC.
        let latest = options.reference_ms.checked_add(DAY_MS)?;
        let newest = Offset::UTC.to_datetime(Timestamp::from_millisecond(latest).ok()?).year();
        // Nine years always contain a leap year, even around 2100.
        for back in 0..9 {
            let mut inferred = Inferred { year: true, ..inferred };
            let Some((at, offset)) = self.in_zone(newest.checked_sub(back)?, &options.zone, &mut inferred) else {
                continue;
            };
            if at.as_millisecond() <= latest {
                return Some(self.finish(at, offset, inferred));
            }
        }
        None
    }

    fn civil(&self, year: i16) -> Option<DateTime> {
        DateTime::new(year, self.month, self.day, self.hour, self.minute, self.second.min(59), self.nanos).ok()
    }

    fn in_zone(&self, year: i16, zone: &Zone, inferred: &mut Inferred) -> Option<(Timestamp, Option<Offset>)> {
        let civil = self.civil(year)?;
        if let Some(offset) = self.offset {
            return Some((offset.to_timestamp(civil).ok()?, Some(offset)));
        }
        match zone {
            Zone::AssumedUtc => {
                inferred.timezone = true;
                Some((Offset::UTC.to_timestamp(civil).ok()?, None))
            }
            Zone::Given(zone) => {
                let at = zone.to_ambiguous_timestamp(civil);
                inferred.dst = at.is_ambiguous();
                let at = at.compatible().ok()?;
                Some((at, Some(zone.to_offset(at))))
            }
        }
    }

    fn finish(&self, at: Timestamp, offset: Option<Offset>, inferred: Inferred) -> EventTime<'a> {
        EventTime {
            epoch_ms: at.as_millisecond(),
            offset_minutes: offset.and_then(|o| o.seconds().checked_div(60)),
            original: Some(self.original),
            inferred,
        }
    }
}

fn digits(bytes: &[u8]) -> Option<i32> {
    bytes.iter().try_fold(0_i32, |total, b| {
        let digit = b.is_ascii_digit().then(|| b.wrapping_sub(b'0'))?;
        total.checked_mul(10)?.checked_add(i32::from(digit))
    })
}

fn clock(bytes: &[u8]) -> Option<(i8, i8, i8)> {
    let [h1, h2, b':', m1, m2, b':', s1, s2] = bytes else {
        return None;
    };
    let hour = digits(&[*h1, *h2])?;
    let minute = digits(&[*m1, *m2])?;
    let second = digits(&[*s1, *s2])?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((hour.try_into().ok()?, minute.try_into().ok()?, second.try_into().ok()?))
}

fn fraction_nanos(number: &str) -> Option<i32> {
    if number.is_empty() || number.len() > 9 {
        return None;
    }
    let missing = u32::try_from(9_usize.checked_sub(number.len())?).ok()?;
    digits(number.as_bytes())?.checked_mul(10_i32.checked_pow(missing)?)
}

/// Java's `zzz`: an abbreviation or an offset. `Some(None)` is an abbreviation that
/// does not have one fixed meaning, such as IST.
fn named_zone(text: &str) -> Option<Option<Offset>> {
    // The American names are the ones RFC 2822 section 4.3 defines.
    let hours = match text {
        "UTC" | "GMT" | "Z" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" => -8,
        _ if text.len() <= 5 && text.bytes().all(|b| b.is_ascii_alphabetic()) => return Some(None),
        _ => return offset(text.strip_prefix("GMT").unwrap_or(text)).map(Some),
    };
    Some(Offset::from_hours(hours).ok())
}

/// `+05:30`, `-0800`
fn offset(text: &str) -> Option<Offset> {
    let (sign, hours, minutes) = match text.as_bytes() {
        [sign, h1, h2, b':', m1, m2] | [sign, h1, h2, m1, m2] => (sign, digits(&[*h1, *h2])?, digits(&[*m1, *m2])?),
        _ => return None,
    };
    // Real offsets run from -12:00 to +14:00.
    if hours > 14 || minutes > 59 {
        return None;
    }
    let seconds = hours.checked_mul(3600)?.checked_add(minutes.checked_mul(60)?)?;
    match sign {
        b'+' => Offset::from_seconds(seconds).ok(),
        b'-' => Offset::from_seconds(seconds.checked_neg()?).ok(),
        _ => None,
    }
}

fn month(name: &[u8]) -> Option<i8> {
    Some(match name {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return None,
    })
}
