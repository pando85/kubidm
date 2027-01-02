//! Kubidm: a length of time in a form, as a number with its unit.

use super::oauth2::duration_words;
use serde::Deserialize;

#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Unit {
    Seconds,
    #[default]
    Minutes,
    Hours,
    Days,
}

const UNITS: [Unit; 4] = [Unit::Seconds, Unit::Minutes, Unit::Hours, Unit::Days];

impl Unit {
    fn seconds(self) -> u32 {
        match self {
            Unit::Seconds => 1,
            Unit::Minutes => 60,
            Unit::Hours => 3600,
            Unit::Days => 86_400,
        }
    }

    /// For the browser and for the reader.
    pub(super) fn words(self) -> &'static str {
        match self {
            Unit::Seconds => "seconds",
            Unit::Minutes => "minutes",
            Unit::Hours => "hours",
            Unit::Days => "days",
        }
    }
}

/// The number and the unit for `seconds`, in the largest unit that is exact.
pub(super) fn in_units(seconds: u32) -> (String, Unit) {
    let unit = UNITS
        .into_iter()
        .rev()
        .find(|unit| seconds >= unit.seconds() && seconds.is_multiple_of(unit.seconds()))
        .unwrap_or(Unit::Seconds);
    ((seconds / unit.seconds()).to_string(), unit)
}

/// What somebody entered, in seconds. Otherwise what is wrong with it.
pub(super) fn in_seconds(number: &str, unit: Unit) -> Result<u32, String> {
    let number = number.trim();
    if number.is_empty() {
        return Err("Enter a number.".to_string());
    }
    if !number.chars().all(|c| c.is_ascii_digit()) {
        return Err("Enter a whole number, without the unit.".to_string());
    }
    let seconds = number
        .parse::<u32>()
        .ok()
        .and_then(|number| number.checked_mul(unit.seconds()))
        .ok_or_else(|| {
            format!(
                "This is too long. It can be at most {}.",
                duration_words(u32::MAX / 86_400 * 86_400)
            )
        })?;
    match seconds {
        0 => Err("Nobody can ever meet 0. Enter 1 or more.".to_string()),
        seconds => Ok(seconds),
    }
}

/// For `admin/length_field.html`. The browser sends the number as `id`, and the unit as `id` with
/// `_unit` after it.
pub(super) struct LengthField<'a> {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) help: &'static str,
    pub(super) number: &'a str,
    pub(super) unit: Unit,
    pub(super) error: Option<&'a str>,
}

impl LengthField<'_> {
    /// The units, and which one is chosen.
    pub(super) fn units(&self) -> Vec<(&'static str, bool)> {
        UNITS
            .into_iter()
            .map(|unit| (unit.words(), unit == self.unit))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_survives_the_form() {
        for (seconds, number, unit) in [
            (1, "1", Unit::Seconds),
            (90, "90", Unit::Seconds),
            (300, "5", Unit::Minutes),
            (5400, "90", Unit::Minutes),
            (7200, "2", Unit::Hours),
            (172_800, "2", Unit::Days),
            (u32::MAX, "4294967295", Unit::Seconds),
        ] {
            assert_eq!(in_units(seconds), (number.to_string(), unit));
            assert_eq!(in_seconds(number, unit), Ok(seconds));
        }
        // The server can have one from before it was refused.
        assert_eq!(in_units(0), ("0".to_string(), Unit::Seconds));
    }

    #[test]
    fn what_is_no_length_is_explained() {
        for (number, unit, words) in [
            ("", Unit::Minutes, "Enter a number."),
            ("  ", Unit::Minutes, "Enter a number."),
            ("five", Unit::Minutes, "whole number"),
            ("5m", Unit::Minutes, "whole number"),
            ("1.5", Unit::Hours, "whole number"),
            ("-5", Unit::Minutes, "whole number"),
            ("+5", Unit::Minutes, "whole number"),
            ("0", Unit::Days, "Enter 1 or more."),
            ("49711", Unit::Days, "at most 49710 days"),
            ("99999999999", Unit::Seconds, "at most 49710 days"),
        ] {
            let error = in_seconds(number, unit).expect_err(number);
            assert!(error.contains(words), "{number}: {error}");
        }
    }
}
