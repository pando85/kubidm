//! Kubidm: every word of the guide, in one place, to review and later to translate.
//!
//! The guide explains the pages of "My account" to somebody who doesn't work in IT. A message says
//! what it is, how it helps and what to do now, in everyday words. It only explains: a warning, a
//! rule or an error always stands on the page itself too. Every sentence has to be true for
//! everybody who sees it.
//!
//! The crab pictures are `static/img/guide/crab-*.webp`.

/// The button below every message. It turns off all of them, so it says so.
pub(crate) const TURN_OFF: &str = "Don't show me tips again";
/// In place of the message, after that.
pub(crate) const OFF: &str = "Tips are off. You can turn them back on in your profile.";
/// The same behind a reset link. Whoever signs in has their own choice.
pub(crate) const OFF_IN_BROWSER: &str = "Tips are off for reset links in this browser.";
pub(crate) const UNDO: &str = "Undo";
/// The switch in the profile.
pub(crate) const SWITCH_TITLE: &str = "Tips";
pub(crate) const SWITCH_HELP: &str =
    "A small crab explains things in plain words, next to what you are doing.";
pub(crate) const SWITCH: &str = "Show tips";

pub(crate) struct Text {
    pub(crate) title: &'static str,
    pub(crate) message: &'static str,
    /// The name of the picture, which is also a state of the animated mascot.
    pub(crate) crab: &'static str,
}

macro_rules! moments {
    ($($(#[$doc:meta])* $moment:ident $id:literal $crab:literal $title:literal $message:literal)*) => {
        /// When there is something to explain. A page or a step has one message at a time.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Moment {
            $($(#[$doc])* $moment,)*
        }

        impl Moment {
            #[cfg(test)]
            pub(crate) const ALL: &'static [Moment] = &[$(Moment::$moment,)*];

            /// Its name in the page and in requests.
            pub(crate) fn id(self) -> &'static str {
                match self {
                    $(Moment::$moment => $id,)*
                }
            }

            pub(crate) fn from_id(id: &str) -> Option<Self> {
                match id {
                    $($id => Some(Moment::$moment),)*
                    _ => None,
                }
            }

            pub(crate) fn text(self) -> Text {
                match self {
                    $(Moment::$moment => Text { title: $title, message: $message, crab: $crab },)*
                }
            }
        }
    };
}

moments! {
    // The credentials, signed in or behind a reset link ------------------------------------------
    /// The rules for the account contradict each other.
    RulesConflict "rules-conflict" "warning"
        "You can't fix this one yourself"
        "The rules for this account don't fit together, so you may not be able to save here. You did nothing wrong. Tell your administrator what this page says."
    /// The new passkey was refused, because the device did not check who uses it.
    PasskeyUnchecked "passkey-unchecked" "guide"
        "Why didn't it work?"
        "Your device has to check that it's really you, with a PIN, a fingerprint or your face. That way, finding your device isn't enough to get in. Turn one of these on, then add the passkey again."
    /// There is no way to sign in yet.
    NothingYet "nothing-yet" "welcome"
        "Choose how you'll sign in"
        "With a passkey, your phone or computer becomes your key, and there's no password to remember. You can also choose a password. Not sure? Start with the passkey."
    /// Only a passkey is allowed, and there is none.
    PasskeyNeeded "passkey-needed" "protect"
        "This account needs a passkey"
        "Your phone or computer becomes your key. There's no password to steal, and it won't work on a fake website. Add one below, and your device shows you what to do."
    /// A generated password, which is not allowed alone.
    GeneratedPassword "generated-password" "guide"
        "Replace the generated password"
        "Somebody could find out a password, so here it isn't enough on its own. Delete the generated password, then add a passkey: your phone or computer becomes your key."
    /// A password, which is not allowed without codes.
    CodeNeeded "code-needed" "protect"
        "A password alone isn't enough here"
        "Somebody could guess or steal it. Add an app on your phone that shows a short code. You then need both to sign in, so the password alone doesn't let anyone in."
    /// Only a password is possible, because no device for passkeys is approved.
    PasswordNeeded "password-needed" "guide"
        "This account needs a password"
        "Your organisation hasn't approved any device for passkeys yet, so you sign in with a password. Set one below. If the page then asks for an authenticator app, add that too."
    /// There are changes, and they can be saved.
    Unsaved "unsaved" "guide"
        "Almost done"
        "Your changes don't count until you save them. Look through the list. If it's right, choose Save changes. If you changed your mind, choose Discard."
    /// Behind a reset link, for an account that already has a way to sign in.
    GettingBackIn "getting-back-in" "welcome"
        "Let's get you back in"
        "Add a new way to sign in below. A passkey is a good choice: your phone or computer becomes your key. If you lost a device, remove it from the list too."
    /// No passkey yet, and it would be possible.
    FirstPasskey "first-passkey" "guide"
        "What's a passkey?"
        "Your phone or computer becomes your key. There's no password to steal, and it won't work on a fake website. Choose Add passkey to make one."
    /// One passkey.
    SecondPasskey "second-passkey" "guide"
        "A spare key is a good idea"
        "You have one passkey. With a second one on another device, you can still sign in if you lose the first. A phone and a computer make a good pair."
    /// There are backup codes, and nothing above applies.
    BackupCodes "backup-codes" "guide"
        "What are backup codes?"
        "They get you in when you don't have your phone. Type one in place of the code from the app. Each works only once, so keep them somewhere safe, but not on your phone."
    /// Nothing above applies.
    WaysIn "ways-in" "idle"
        "This is how you get in"
        "The list shows everything you can sign in with. Remove what you no longer use. It's good to have two ways, in case you lose one."

    // The steps of the credentials ---------------------------------------------------------------
    AddPasskey "add-passkey" "guide"
        "Your device does the work"
        "Your browser asks where to keep the passkey. Choose a phone or computer that you use a lot. It may ask for a PIN, a fingerprint or your face. This site never gets them."
    AddApprovedPasskey "add-approved-passkey" "guide"
        "Have the right device ready"
        "Your organisation only accepts certain devices here. Often that's a security key, a small stick that you plug in. Not sure which one? Ask your administrator."
    NewPassword "new-password" "guide"
        "Long is better than complicated"
        "Take four words that have nothing to do with each other. That's easy to remember and hard to guess. Don't use a password that you already have somewhere else."
    AddApp "add-app" "guide"
        "What's an authenticator app?"
        "It's an app on your phone that shows a short code, and the code keeps changing. You need it together with your password, so a stolen password isn't enough. No app yet? Ask your administrator which one to use."
    AddSshKey "add-ssh-key" "guide"
        "What's an SSH key?"
        "It can let you log in to servers without typing your password. It has two halves: the private one stays on your computer, and the public one goes here. If nobody asked you for one, you don't need it."
    UnixPassword "unix-password" "guide"
        "What's this password for?"
        "It's for logging in to servers that run Linux. Choose a different one from the password that you sign in with here. If you don't work with such servers, you don't need it."
    /// The server no longer has the unsaved changes.
    TimeIsUp "time-is-up" "idle"
        "Nothing is broken"
        "Changes that you don't save are only kept for a short time. Everything you saved before is still there. Choose Start again when you're ready."

    // The profile --------------------------------------------------------------------------------
    ProfileLocked "profile-locked" "protect"
        "Why is this locked?"
        "So that somebody who finds your computer open can't change your details. Choose Unlock to edit and show that it's you, the same way you sign in. After a while it locks again."
    /// This session can never change anything.
    ProfileReadOnly "profile-read-only" "idle"
        "You can look, but not change"
        "You can't change your details the way you're signed in now. Is something here wrong? Ask your administrator to correct it."
    ProfileEdit "profile-edit" "guide"
        "Your name, as others see it"
        "Colleagues and apps see your display name. Your username is what you type to sign in. Change what you like: you can check everything on the next page before it's saved."
    ProfileReview "profile-review" "guide"
        "One last look"
        "For each change you see the new version first, and then what it was before. If it's right, choose Save changes. If not, choose Discard, and everything stays as it was."

    // Wi-Fi and devices --------------------------------------------------------------------------
    WifiNone "wifi-none" "guide"
        "Why a password just for Wi-Fi?"
        "Some networks ask for a username and a password. With a separate one, your phone doesn't have to store the password you sign in with. Make one here, then enter it on your devices."
    Wifi "wifi" "guide"
        "Now connect your devices"
        "On your phone or computer, choose the Wi-Fi network. Then enter your username and this password. If you lose a device, make a new password here. The old one can't be used to connect any more."
    AddDevice "add-device" "guide"
        "Use your phone or another computer"
        "Point your phone's camera at the square code, or open the link on the other computer. There you add a passkey for that device. Only open it yourself: whoever has it can add their own key."
}

impl Moment {
    /// With `KUBIDM_GUIDED_UI=subtle` only these have a message: what is missing, and the steps.
    pub(crate) fn is_in_subtle(self) -> bool {
        matches!(
            self,
            Moment::RulesConflict
                | Moment::PasskeyUnchecked
                | Moment::NothingYet
                | Moment::PasskeyNeeded
                | Moment::GeneratedPassword
                | Moment::CodeNeeded
                | Moment::PasswordNeeded
                | Moment::AddPasskey
                | Moment::AddApprovedPasskey
                | Moment::NewPassword
                | Moment::AddApp
                | Moment::AddSshKey
                | Moment::UnixPassword
                | Moment::TimeIsUp
        )
    }

    /// The page that explains this also has the switch.
    pub(crate) fn is_beside_switch(self) -> bool {
        matches!(
            self,
            Moment::ProfileLocked | Moment::ProfileReadOnly | Moment::ProfileEdit
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_is_short_and_plain() {
        for moment in Moment::ALL {
            let Text {
                title,
                message,
                crab,
            } = moment.text();
            assert_eq!(Moment::from_id(moment.id()), Some(*moment));
            assert!(title.len() <= 40, "{moment:?}: {title}");
            assert!(message.len() <= 210, "{moment:?}: {}", message.len());
            assert!(message.ends_with('.'), "{moment:?}");
            for sentence in message.split_inclusive(['.', '?', ':']) {
                let words = sentence.split_whitespace().count();
                assert!(words <= 22, "{moment:?}: {words} words: {sentence}");
            }
            let picture = format!(
                "{}/static/img/guide/crab-{crab}.webp",
                env!("CARGO_MANIFEST_DIR")
            );
            assert!(std::path::Path::new(&picture).exists(), "{picture}");
            let all = format!("{title} {message}").to_lowercase();
            for jargon in [
                "phishing",
                "credential",
                "policy",
                "totp",
                "webauthn",
                "attest",
                "posix",
                "mfa",
                "factor",
                "enrol",
            ] {
                assert!(!all.contains(jargon), "{moment:?}: {jargon}");
            }
        }
    }
}
