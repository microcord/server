//! Recurrence rules for scheduled events: the subset of RFC 5545 that the
//! client can set, its validation, and finding the next occurrence.

use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::models::ts;

pub mod freq {
    pub const YEARLY: i16 = 0;
    pub const MONTHLY: i16 = 1;
    pub const WEEKLY: i16 = 2;
    pub const DAILY: i16 = 3;
}

/// The weekday sets a daily rule may be limited to.
const DAILY_SETS: &[&[u8]] = &[&[0, 1, 2, 3, 4], &[1, 2, 3, 4, 5], &[6, 0, 1, 2, 3], &[4, 5], &[5, 6], &[6, 0]];

/// How far ahead to look for an occurrence before giving up.
const HORIZON_DAYS: i64 = 366 * 6;

#[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct NWeekday {
    pub n: u8,
    pub day: u8,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct Rule {
    pub start: DateTime<Utc>,
    #[serde(default)]
    pub end: Option<DateTime<Utc>>,
    pub frequency: i16,
    #[serde(default = "one")]
    pub interval: i32,
    #[serde(default)]
    pub by_weekday: Option<Vec<u8>>,
    #[serde(default)]
    pub by_n_weekday: Option<Vec<NWeekday>>,
    #[serde(default)]
    pub by_month: Option<Vec<u8>>,
    #[serde(default)]
    pub by_month_day: Option<Vec<u8>>,
    #[serde(default)]
    pub by_year_day: Option<Vec<u16>>,
    #[serde(default)]
    pub count: Option<i32>,
}

fn one() -> i32 {
    1
}

fn nonempty<T>(v: &Option<Vec<T>>) -> Option<&Vec<T>> {
    v.as_ref().filter(|v| !v.is_empty())
}

impl Rule {
    pub fn json(&self) -> Value {
        json!({
            "start": ts(&self.start),
            "end": self.end.as_ref().map(ts),
            "frequency": self.frequency,
            "interval": self.interval,
            "by_weekday": self.by_weekday,
            "by_n_weekday": self.by_n_weekday.as_ref().map(|v| v.iter().map(|w| json!({"n": w.n, "day": w.day})).collect::<Vec<_>>()),
            "by_month": self.by_month,
            "by_month_day": self.by_month_day,
            "by_year_day": self.by_year_day,
            "count": self.count,
        })
    }

    /// Parses and checks a rule sent by a client. The error is a message for
    /// the `recurrence_rule` field.
    pub fn parse(v: &Value) -> Result<Rule, String> {
        let r: Rule = serde_json::from_value(v.clone()).map_err(|e| format!("Invalid recurrence rule: {e}"))?;
        r.check()?;
        Ok(r)
    }

    fn check(&self) -> Result<(), String> {
        if self.end.is_some() || self.count.is_some() || nonempty(&self.by_year_day).is_some() {
            return Err("end, count and by_year_day cannot be set.".into());
        }
        if !(freq::YEARLY..=freq::DAILY).contains(&self.frequency) {
            return Err("frequency must be one of {0, 1, 2, 3}.".into());
        }
        let wd = nonempty(&self.by_weekday);
        let nwd = nonempty(&self.by_n_weekday);
        let md = nonempty(&self.by_month).is_some() || nonempty(&self.by_month_day).is_some();
        if [wd.is_some(), nwd.is_some(), md].iter().filter(|b| **b).count() > 1 {
            return Err("by_weekday, by_n_weekday and by_month with by_month_day cannot be combined.".into());
        }
        if self.interval != 1 && !(self.frequency == freq::WEEKLY && self.interval == 2) {
            return Err("interval can only be 2 for weekly events.".into());
        }
        if let Some(wd) = wd {
            if wd.iter().any(|d| *d > 6) {
                return Err("by_weekday values must be between 0 and 6.".into());
            }
            match self.frequency {
                freq::DAILY => {
                    let mut sorted = wd.clone();
                    sorted.sort_unstable();
                    let ok = DAILY_SETS.iter().any(|s| {
                        let mut s = s.to_vec();
                        s.sort_unstable();
                        s == sorted
                    });
                    if !ok {
                        return Err("by_weekday is not an allowed set of days.".into());
                    }
                }
                freq::WEEKLY if wd.len() != 1 => return Err("Weekly events can recur on one day only.".into()),
                freq::WEEKLY => {}
                _ => return Err("by_weekday is only valid for daily and weekly events.".into()),
            }
        }
        if let Some(n) = nwd {
            if self.frequency != freq::MONTHLY {
                return Err("by_n_weekday is only valid for monthly events.".into());
            }
            if n.len() != 1 || !(1..=5).contains(&n[0].n) || n[0].day > 6 {
                return Err("by_n_weekday must hold one entry with n between 1 and 5.".into());
            }
        }
        if md {
            if self.frequency != freq::YEARLY {
                return Err("by_month and by_month_day are only valid for yearly events.".into());
            }
            let (Some(m), Some(d)) = (nonempty(&self.by_month), nonempty(&self.by_month_day)) else {
                return Err("by_month and by_month_day must both be set.".into());
            };
            if m.len() != 1 || d.len() != 1 || !(1..=12).contains(&m[0]) || !(1..=31).contains(&d[0]) {
                return Err("by_month and by_month_day must each hold one valid value.".into());
            }
            if NaiveDate::from_ymd_opt(2024, m[0] as u32, d[0] as u32).is_none() {
                return Err("by_month_day is not a day of that month.".into());
            }
        }
        Ok(())
    }

    /// Whether the rule has an occurrence on this calendar day (UTC).
    fn matches(&self, day: NaiveDate) -> bool {
        let start = self.start.date_naive();
        if day < start {
            return false;
        }
        let weekday = day.weekday().num_days_from_monday() as u8;
        match self.frequency {
            freq::DAILY => nonempty(&self.by_weekday).is_none_or(|w| w.contains(&weekday)),
            freq::WEEKLY => {
                let want = nonempty(&self.by_weekday).map(|w| w[0]).unwrap_or(start.weekday().num_days_from_monday() as u8);
                let monday = |d: NaiveDate| d - Duration::days(d.weekday().num_days_from_monday() as i64);
                let weeks = (monday(day) - monday(start)).num_days() / 7;
                weekday == want && weeks % self.interval.max(1) as i64 == 0
            }
            freq::MONTHLY => match nonempty(&self.by_n_weekday) {
                Some(n) => weekday == n[0].day && (day.day() - 1) / 7 + 1 == n[0].n as u32,
                None => day.day() == start.day(),
            },
            freq::YEARLY => match (nonempty(&self.by_month), nonempty(&self.by_month_day)) {
                (Some(m), Some(d)) => day.month() == m[0] as u32 && day.day() == d[0] as u32,
                _ => day.month() == start.month() && day.day() == start.day(),
            },
            _ => false,
        }
    }

    /// Whether an occurrence starts exactly at `t`.
    pub fn occurs_at(&self, t: DateTime<Utc>) -> bool {
        t.time() == self.start.time() && self.matches(t.date_naive()) && self.end.is_none_or(|e| t <= e)
    }

    /// The first occurrence strictly after `after`, if any.
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let first = after.date_naive().max(self.start.date_naive());
        let time = self.start.time();
        (0..HORIZON_DAYS)
            .map(|i| first + Duration::days(i))
            .filter(|d| self.matches(*d))
            .map(|d| d.and_time(time).and_utc())
            .find(|t| *t > after)
            .filter(|t| self.end.is_none_or(|e| *t <= e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn rule(v: Value) -> Result<Rule, String> {
        Rule::parse(&v)
    }

    #[test]
    fn validation() {
        // 2030-01-02 is a Wednesday.
        let s = "2030-01-02T18:00:00Z";
        assert!(rule(json!({"start": s, "frequency": 3, "interval": 1, "by_weekday": [0, 1, 2, 3, 4]})).is_ok());
        assert!(rule(json!({"start": s, "frequency": 3, "interval": 1, "by_weekday": [0, 2]})).is_err());
        assert!(rule(json!({"start": s, "frequency": 2, "interval": 2, "by_weekday": [2]})).is_ok());
        assert!(rule(json!({"start": s, "frequency": 2, "interval": 3, "by_weekday": [2]})).is_err());
        assert!(rule(json!({"start": s, "frequency": 2, "interval": 1, "by_weekday": [1, 2]})).is_err());
        assert!(rule(json!({"start": s, "frequency": 1, "interval": 1, "by_n_weekday": [{"n": 4, "day": 2}]})).is_ok());
        assert!(rule(json!({"start": s, "frequency": 1, "interval": 1, "by_weekday": [2]})).is_err());
        assert!(rule(json!({"start": s, "frequency": 0, "interval": 1, "by_month": [7], "by_month_day": [24]})).is_ok());
        assert!(rule(json!({"start": s, "frequency": 0, "interval": 1, "by_month": [2], "by_month_day": [31]})).is_err());
        assert!(rule(json!({"start": s, "frequency": 3, "interval": 1, "count": 3})).is_err());
    }

    #[test]
    fn next_occurrences() {
        let s = "2030-01-02T18:00:00Z";
        let every_other_wed = rule(json!({"start": s, "frequency": 2, "interval": 2, "by_weekday": [2]})).unwrap();
        assert_eq!(every_other_wed.next_after(at(s)), Some(at("2030-01-16T18:00:00Z")));
        assert!(every_other_wed.occurs_at(at("2030-01-30T18:00:00Z")));
        assert!(!every_other_wed.occurs_at(at("2030-01-23T18:00:00Z")));

        let weekdays = rule(json!({"start": s, "frequency": 3, "interval": 1, "by_weekday": [0, 1, 2, 3, 4]})).unwrap();
        // Friday the 4th, then Monday the 7th.
        assert_eq!(weekdays.next_after(at("2030-01-03T19:00:00Z")), Some(at("2030-01-04T18:00:00Z")));
        assert_eq!(weekdays.next_after(at("2030-01-04T18:00:00Z")), Some(at("2030-01-07T18:00:00Z")));

        let fourth_wed = rule(json!({"start": s, "frequency": 1, "interval": 1, "by_n_weekday": [{"n": 4, "day": 2}]})).unwrap();
        assert_eq!(fourth_wed.next_after(at(s)), Some(at("2030-01-23T18:00:00Z")));
        assert_eq!(fourth_wed.next_after(at("2030-01-23T18:00:00Z")), Some(at("2030-02-27T18:00:00Z")));

        let july_24 = rule(json!({"start": s, "frequency": 0, "interval": 1, "by_month": [7], "by_month_day": [24]})).unwrap();
        assert_eq!(july_24.next_after(at(s)), Some(at("2030-07-24T18:00:00Z")));
        assert_eq!(july_24.next_after(at("2030-07-24T18:00:00Z")), Some(at("2031-07-24T18:00:00Z")));
    }
}
