//! Dates in UTC, as S3 and PostgreSQL write them. Days from 1970 to calendar
//! dates and back by the usual arithmetic (Howard Hinnant's), so no date
//! library is needed.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `20261128T151307Z`: SigV4's form, and how backups are named, so names sort by time.
pub fn compact(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

/// `2026-11-28 15:13:07+00`: what PostgreSQL takes as a time to recover to.
pub fn postgres(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}+00", s / 3600, s / 60 % 60, s % 60)
}

/// Reads `2026-11-28T15:13:07Z`, `2026-11-28T15:13:07.123Z`, `2026-11-28 15:13:07+00:00`
/// or `20261128T151307Z`. A time zone other than UTC is given as an offset.
pub fn parse(text: &str) -> Option<i64> {
    let t = text.trim();
    let digits = |s: &str| -> Option<i64> { (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten() };
    if t.len() == 16 && t.as_bytes()[8] == b'T' && t.ends_with('Z') {
        let (y, mo, d) = (digits(&t[0..4])?, digits(&t[4..6])?, digits(&t[6..8])?);
        let (h, mi, s) = (digits(&t[9..11])?, digits(&t[11..13])?, digits(&t[13..15])?);
        return check(y, mo, d, h, mi, s, 0);
    }
    if t.len() < 19 || !matches!(t.as_bytes()[10], b'T' | b' ') || &t[4..5] != "-" || &t[7..8] != "-" || &t[13..14] != ":" || &t[16..17] != ":" {
        return None;
    }
    let (y, mo, d) = (digits(&t[0..4])?, digits(&t[5..7])?, digits(&t[8..10])?);
    let (h, mi, s) = (digits(&t[11..13])?, digits(&t[14..16])?, digits(&t[17..19])?);
    let mut rest = &t[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction.find(|c: char| !c.is_ascii_digit()).unwrap_or(fraction.len());
        rest = &fraction[end..];
    }
    let offset = match rest {
        "Z" | "" | "+00" | "+00:00" => 0,
        _ => {
            let sign = match &rest[..1] {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            let hm = rest[1..].replace(':', "");
            let (oh, om) = match hm.len() {
                2 => (digits(&hm)?, 0),
                4 => (digits(&hm[..2])?, digits(&hm[2..])?),
                _ => return None,
            };
            sign * (oh * 3600 + om * 60)
        }
    };
    check(y, mo, d, h, mi, s, offset)
}

fn check(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, offset: i64) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + s - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_go_both_ways() {
        assert_eq!(compact(0), "19700101T000000Z");
        assert_eq!(compact(1_369_353_600), "20130524T000000Z");
        assert_eq!(compact(951_782_400), "20000229T000000Z", "a leap day");
        assert_eq!(postgres(1_795_878_787), "2026-11-28 15:13:07+00");
        for t in [0, 951_782_400, 1_795_878_787, 4_102_444_799] {
            assert_eq!(parse(&compact(t)), Some(t));
        }
    }

    #[test]
    fn the_usual_ways_of_writing_a_time_are_read() {
        let t = 1_795_878_787;
        for text in ["2026-11-28T15:13:07Z", "2026-11-28T15:13:07.000Z", "2026-11-28 15:13:07+00", "2026-11-28T16:13:07+01:00", "2026-11-28T10:13:07-0500"] {
            assert_eq!(parse(text), Some(t), "{text}");
        }
        for bad in ["yesterday", "2026-13-01T00:00:00Z", "2026-11-28", "2026-11-28T15:13:07+x"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
