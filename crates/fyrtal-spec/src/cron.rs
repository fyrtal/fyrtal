//! Schedules for jobs, in the five fields everyone knows from cron:
//! minute, hour, day of the month, month, day of the week. Times are UTC.
//!
//! Supported in each field: `*`, a number, a range `a-b`, a list `a,b,c`, and
//! a step `*/n` or `a-b/n`. Day of the week is 0 to 6 from Sunday; 7 is
//! Sunday too. As in cron, when both day fields are restricted a day matches
//! if either does. Names (`MON`, `JAN`) and `@daily` are not supported: one
//! way to write a schedule is enough.

/// A parsed schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    /// Whether the day-of-month and day-of-week fields were given as anything but `*`.
    days_given: bool,
    weekdays_given: bool,
}

fn field(text: &str, what: &str, min: u32, max: u32) -> Result<u64, String> {
    let mut bits = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step: u32 = step.parse().map_err(|_| format!("{what}: {step:?} is not a step"))?;
                if step == 0 {
                    return Err(format!("{what}: a step of 0 never comes"));
                }
                (range, step)
            }
            None => (part, 1),
        };
        let number = |n: &str| n.parse::<u32>().map_err(|_| format!("{what}: {n:?} is not a number"));
        let (from, to) = match range {
            "*" => (min, max),
            _ => match range.split_once('-') {
                Some((a, b)) => (number(a)?, number(b)?),
                // `5/15` means "from 5 on, every 15", as in cron.
                None if part.contains('/') => (number(range)?, max),
                None => (number(range)?, number(range)?),
            },
        };
        if from < min || to > max || from > to {
            return Err(format!("{what}: {range} is outside {min} to {max}"));
        }
        let mut n = from;
        while n <= to {
            bits |= 1 << n;
            let Some(next) = n.checked_add(step) else {
                break;
            };
            n = next;
        }
    }
    Ok(bits)
}

/// Days since 1970-01-01 for a date, and back. From Howard Hinnant's algorithms.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl Schedule {
    pub fn parse(text: &str) -> Result<Self, String> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err(format!(
                "a schedule has five fields (minute, hour, day of the month, month, day of the week), this has {}",
                fields.len()
            ));
        };
        // Sunday may be written 0 or 7.
        let weekdays = field(weekday, "day of the week", 0, 7)?;
        Ok(Schedule {
            minutes: field(minute, "minute", 0, 59)?,
            hours: field(hour, "hour", 0, 23)? as u32,
            days: field(day, "day of the month", 1, 31)? as u32,
            months: field(month, "month", 1, 12)? as u16,
            weekdays: ((weekdays | (weekdays >> 7)) & 0x7f) as u8,
            days_given: day != "*",
            weekdays_given: weekday != "*",
        })
    }

    fn day_matches(&self, month: u32, day: u32, weekday: u32) -> bool {
        if self.months & (1 << month) == 0 {
            return false;
        }
        let by_date = self.days & (1 << day) != 0;
        let by_weekday = self.weekdays & (1 << weekday) != 0;
        match (self.days_given, self.weekdays_given) {
            (true, true) => by_date || by_weekday,
            _ => by_date && by_weekday,
        }
    }

    /// The first time after `after` (seconds since 1970, UTC) that the
    /// schedule names, or `None` for one that never comes, such as the 31st of
    /// February.
    pub fn next_after(&self, after: i64) -> Option<i64> {
        let start = after.div_euclid(60) + 1;
        let first_day = start.div_euclid(1440);
        // Eight years hold every date there is, leap day included.
        for day in first_day..first_day + 8 * 366 {
            let (_, month, date) = civil_from_days(day);
            // 1970-01-01 was a Thursday.
            let weekday = (day + 4).rem_euclid(7) as u32;
            if !self.day_matches(month, date, weekday) {
                continue;
            }
            let from_minute = if day == first_day { start.rem_euclid(1440) } else { 0 };
            for minute in from_minute..1440 {
                if self.hours & (1 << (minute / 60)) != 0 && self.minutes & (1 << (minute % 60)) != 0 {
                    return Some((day * 1440 + minute) * 60);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i64, mo: u32, d: u32, h: i64, mi: i64) -> i64 {
        days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60
    }

    fn next(schedule: &str, from: i64) -> i64 {
        Schedule::parse(schedule).unwrap().next_after(from).unwrap()
    }

    #[test]
    fn dates_convert_both_ways() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        for (y, m, d) in [(2000, 2, 29), (2024, 12, 31), (2026, 11, 26), (2100, 3, 1), (1999, 1, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 28), 2, "2024 is a leap year");
        assert_eq!(days_from_civil(2100, 3, 1) - days_from_civil(2100, 2, 28), 1, "2100 is not");
    }

    #[test]
    fn finds_the_next_time() {
        let noon = at(2026, 11, 26, 12, 0);
        assert_eq!(next("* * * * *", noon), noon + 60, "strictly after, never the same minute");
        assert_eq!(next("* * * * *", noon + 59), noon + 60);
        assert_eq!(next("*/15 * * * *", noon + 60), noon + 15 * 60);
        assert_eq!(next("0 3 * * *", noon), at(2026, 11, 27, 3, 0));
        assert_eq!(next("30 2 1 * *", noon), at(2026, 12, 1, 2, 30));
        assert_eq!(next("0 0 1 1 *", noon), at(2027, 1, 1, 0, 0));
        assert_eq!(next("0 9-17/4 * * *", noon), at(2026, 11, 26, 13, 0));
        assert_eq!(next("5,35 * * * *", noon + 6 * 60), noon + 35 * 60);
        assert_eq!(next("10/20 * * * *", noon), noon + 10 * 60);
    }

    #[test]
    fn days_of_the_week_count_from_sunday() {
        // 2026-11-26 is a Thursday.
        let thursday = at(2026, 11, 26, 12, 0);
        assert_eq!(next("0 8 * * 1", thursday), at(2026, 11, 30, 8, 0), "Monday");
        assert_eq!(next("0 8 * * 0", thursday), at(2026, 11, 29, 8, 0), "Sunday");
        assert_eq!(next("0 8 * * 7", thursday), at(2026, 11, 29, 8, 0), "Sunday, written 7");
        assert_eq!(next("0 8 * * 1-5", thursday), at(2026, 11, 27, 8, 0), "a working day");
        // Both day fields given: either is enough, as in cron.
        assert_eq!(next("0 8 1 * 6", thursday), at(2026, 11, 28, 8, 0), "the Saturday comes before the 1st");
    }

    #[test]
    fn the_leap_day_is_found_and_an_impossible_date_is_not() {
        assert_eq!(next("0 0 29 2 *", at(2026, 11, 26, 0, 0)), at(2028, 2, 29, 0, 0));
        assert_eq!(Schedule::parse("0 0 31 2 *").unwrap().next_after(0), None);
    }

    #[test]
    fn refuses_what_is_not_a_schedule() {
        for bad in ["", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "a * * * *", "5-1 * * * *", "@daily", "* * * * MON"] {
            assert!(Schedule::parse(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(Schedule::parse("  0   3  * * *  ").is_ok(), "spaces between fields do not matter");
    }
}
