//! Kubidm: the strength check of a new password. Every way to set one uses it, with the limit of
//! the configuration of this server.

use crate::prelude::*;
use kubidm_proto::{config::PasswordMinimumStrength, internal::PasswordFeedback};
use zxcvbn::{
    feedback::{Suggestion, Warning},
    zxcvbn,
};

/// Refuse a password that has a name of the account in it, or whose score is below `minimum`, and
/// say how to make it better. A password that is accepted gets no feedback, although zxcvbn has some
/// for a score of 2.
pub(crate) fn check_pw_strength(
    cleartext: &str,
    related_inputs: &[&str],
    minimum: PasswordMinimumStrength,
) -> Result<(), Vec<PasswordFeedback>> {
    // zxcvbn doesn't appear to be picking up related inputs, so we check
    // these manually. This can sometimes trip up if the input is short,
    // such as a user with the name "a".
    if related_inputs
        .iter()
        .any(|related| cleartext.contains(related))
    {
        return Err(vec![
            PasswordFeedback::NamesAndSurnamesByThemselvesAreEasyToGuess,
            PasswordFeedback::AvoidDatesAndYearsThatAreAssociatedWithYou,
        ]);
    }

    let entropy = zxcvbn(cleartext, related_inputs);
    if u8::from(entropy.score()) >= minimum.score() {
        return Ok(());
    }

    let Some(feedback) = entropy.feedback() else {
        // A score of 3 is not enough here, but zxcvbn only has feedback for lower ones.
        security_info!("the password is too weak, without feedback from zxcvbn");
        return Err(vec![
            PasswordFeedback::UseAFewWordsAvoidCommonPhrases,
            PasswordFeedback::AddAnotherWordOrTwo,
            PasswordFeedback::NoNeedForSymbolsDigitsOrUppercaseLetters,
        ]);
    };
    security_info!(?feedback, "pw quality feedback");

    Err(feedback
        .suggestions()
        .iter()
        .copied()
        .map(from_suggestion)
        .chain(feedback.warning().map(from_warning))
        .collect())
}

fn from_suggestion(suggestion: Suggestion) -> PasswordFeedback {
    match suggestion {
        Suggestion::UseAFewWordsAvoidCommonPhrases => {
            PasswordFeedback::UseAFewWordsAvoidCommonPhrases
        }
        Suggestion::NoNeedForSymbolsDigitsOrUppercaseLetters => {
            PasswordFeedback::NoNeedForSymbolsDigitsOrUppercaseLetters
        }
        Suggestion::AddAnotherWordOrTwo => PasswordFeedback::AddAnotherWordOrTwo,
        Suggestion::CapitalizationDoesntHelpVeryMuch => {
            PasswordFeedback::CapitalizationDoesntHelpVeryMuch
        }
        Suggestion::AllUppercaseIsAlmostAsEasyToGuessAsAllLowercase => {
            PasswordFeedback::AllUppercaseIsAlmostAsEasyToGuessAsAllLowercase
        }
        Suggestion::ReversedWordsArentMuchHarderToGuess => {
            PasswordFeedback::ReversedWordsArentMuchHarderToGuess
        }
        Suggestion::PredictableSubstitutionsDontHelpVeryMuch => {
            PasswordFeedback::PredictableSubstitutionsDontHelpVeryMuch
        }
        Suggestion::UseALongerKeyboardPatternWithMoreTurns => {
            PasswordFeedback::UseALongerKeyboardPatternWithMoreTurns
        }
        Suggestion::AvoidRepeatedWordsAndCharacters => {
            PasswordFeedback::AvoidRepeatedWordsAndCharacters
        }
        Suggestion::AvoidSequences => PasswordFeedback::AvoidSequences,
        Suggestion::AvoidRecentYears => PasswordFeedback::AvoidRecentYears,
        Suggestion::AvoidYearsThatAreAssociatedWithYou => {
            PasswordFeedback::AvoidYearsThatAreAssociatedWithYou
        }
        Suggestion::AvoidDatesAndYearsThatAreAssociatedWithYou => {
            PasswordFeedback::AvoidDatesAndYearsThatAreAssociatedWithYou
        }
    }
}

fn from_warning(warning: Warning) -> PasswordFeedback {
    match warning {
        Warning::StraightRowsOfKeysAreEasyToGuess => {
            PasswordFeedback::StraightRowsOfKeysAreEasyToGuess
        }
        Warning::ShortKeyboardPatternsAreEasyToGuess => {
            PasswordFeedback::ShortKeyboardPatternsAreEasyToGuess
        }
        Warning::RepeatsLikeAaaAreEasyToGuess => PasswordFeedback::RepeatsLikeAaaAreEasyToGuess,
        Warning::RepeatsLikeAbcAbcAreOnlySlightlyHarderToGuess => {
            PasswordFeedback::RepeatsLikeAbcAbcAreOnlySlightlyHarderToGuess
        }
        Warning::ThisIsATop10Password => PasswordFeedback::ThisIsATop10Password,
        Warning::ThisIsATop100Password => PasswordFeedback::ThisIsATop100Password,
        Warning::ThisIsACommonPassword => PasswordFeedback::ThisIsACommonPassword,
        Warning::ThisIsSimilarToACommonlyUsedPassword => {
            PasswordFeedback::ThisIsSimilarToACommonlyUsedPassword
        }
        Warning::SequencesLikeAbcAreEasyToGuess => PasswordFeedback::SequencesLikeAbcAreEasyToGuess,
        Warning::RecentYearsAreEasyToGuess => PasswordFeedback::RecentYearsAreEasyToGuess,
        Warning::AWordByItselfIsEasyToGuess => PasswordFeedback::AWordByItselfIsEasyToGuess,
        Warning::DatesAreOftenEasyToGuess => PasswordFeedback::DatesAreOftenEasyToGuess,
        Warning::NamesAndSurnamesByThemselvesAreEasyToGuess => {
            PasswordFeedback::NamesAndSurnamesByThemselvesAreEasyToGuess
        }
        Warning::CommonNamesAndSurnamesAreEasyToGuess => {
            PasswordFeedback::CommonNamesAndSurnamesAreEasyToGuess
        }
    }
}

#[cfg(test)]
mod tests {
    use super::check_pw_strength;
    use kubidm_proto::{
        config::PasswordMinimumStrength::{self, Four, Three, Two},
        internal::PasswordFeedback,
    };
    use zxcvbn::zxcvbn;

    #[test]
    fn test_password_strength_for_each_minimum() {
        let more = || vec![PasswordFeedback::AddAnotherWordOrTwo];
        let generic = || {
            vec![
                PasswordFeedback::UseAFewWordsAvoidCommonPhrases,
                PasswordFeedback::AddAnotherWordOrTwo,
                PasswordFeedback::NoNeedForSymbolsDigitsOrUppercaseLetters,
            ]
        };
        // The shortest passwords for each score, and the longest ones below it.
        for (password, score, at_two, at_three, at_four) in [
            ("vq7Rk-", 1, Err(more()), Err(more()), Err(more())),
            ("vq7Rk-2", 2, Ok(()), Err(more()), Err(more())),
            ("vq7Rk-2m", 2, Ok(()), Err(more()), Err(more())),
            ("vq7Rk-2mX", 3, Ok(()), Ok(()), Err(generic())),
            ("vq7Rk-2mXz", 3, Ok(()), Ok(()), Err(generic())),
            ("vq7Rk-2mXzL", 4, Ok(()), Ok(()), Ok(())),
        ] {
            assert_eq!(u8::from(zxcvbn(password, &[]).score()), score, "{password}");
            let check = |minimum| check_pw_strength(password, &[], minimum);
            assert_eq!(check(Two), at_two, "{password}");
            assert_eq!(check(Three), at_three, "{password}");
            assert_eq!(check(Four), at_four, "{password}");

            for minimum in [Two, Three, Four] {
                // The bad list tool relies on it.
                assert!(
                    check(minimum).is_err()
                        || password.chars().count() >= minimum.shortest_password(),
                    "{password} {minimum}"
                );
            }
        }
        assert_eq!(PasswordMinimumStrength::default(), Four);
    }

    /// Names, and passwords that everybody uses, are refused with every value.
    #[test]
    fn test_password_strength_at_the_lowest_minimum() {
        let mail = "testperson1@example.com";
        let with_name = "testperson1-7k!qz";
        for password in [mail, with_name] {
            assert_eq!(check_pw_strength(password, &[], Four), Ok(()), "{password}");
        }
        for (password, related_inputs) in [
            (mail, &[mail, "testperson1"][..]),
            (with_name, &[mail, "testperson1"]),
            ("Testperson1", &[mail, "testperson1"]),
            ("password123", &[]),
            ("qwertyuiop", &[]),
            ("aaaaaaaaaaaaaaa", &[]),
        ] {
            let feedback = check_pw_strength(password, related_inputs, Two).expect_err(password);
            assert!(!feedback.is_empty(), "{password}");
        }
    }
}
