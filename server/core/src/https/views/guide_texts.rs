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

// The crab that moves about on the page says the message in a bubble, in fewer words.
/// The button that sends it back to its place.
pub(crate) const GOT_IT: &str = "Got it";
/// What the small crab in its place does, for screen readers. The title of the message follows.
pub(crate) const OPEN: &str = "Show the tip:";
/// Before a message, for screen readers.
pub(crate) const TIP: &str = "Tip:";
/// It has a message, but it waits until somebody asks for it. The title follows.
pub(crate) const READY: &str = "A tip is ready:";
/// Before the message, after something went well. A different one each time.
pub(crate) const CALLS: &[&str] = &[
    "Nicely done!",
    "That worked!",
    "Ta-da!",
    "High five!",
    "Hooray!",
];

pub(crate) struct Text {
    pub(crate) title: &'static str,
    pub(crate) message: &'static str,
    /// The name of the picture, which is also a state of the animated mascot.
    pub(crate) crab: &'static str,
}

/// Why the crab comes. It decides how: see `static/modules/guide_crab_director.mjs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Situation {
    /// It explains something on the page.
    Explain,
    /// Something happened.
    Happened,
    /// Another page or step begins.
    Scene,
    /// Something is wrong. It comes calmly, and never cheers.
    Warning,
}

impl Situation {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Situation::Explain => "explain",
            Situation::Happened => "happened",
            Situation::Scene => "scene",
            Situation::Warning => "warning",
        }
    }
}

/// What the crab that moves about on the page needs to know about a message.
pub(crate) struct Visit {
    pub(crate) situation: Situation,
    /// Somebody is in the middle of something. The crab waits longer, and has no surprises.
    pub(crate) task: bool,
    /// What the message is about, as a CSS selector for the page. It is never covered. The first one
    /// that can be seen counts, and there may be none.
    pub(crate) about: &'static str,
    /// The card or the note that the crab belongs to, if that is not the one around `about`.
    pub(crate) near: &'static str,
    pub(crate) title: &'static str,
    /// The message in the bubble, about 110 letters.
    pub(crate) short: &'static str,
    /// Something went well, and the crab may be happy about it.
    pub(crate) cheer: bool,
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
        "With a passkey on a second device, you can still sign in if you lose the first. A phone and a computer make a good pair."
    /// There are backup codes, and nothing above applies.
    BackupCodes "backup-codes" "guide"
        "What are backup codes?"
        "They get you in when you don't have your phone. Type one in place of the code from the app. Each works only once, so keep them somewhere safe, but not on your phone."
    /// Nothing above applies.
    WaysIn "ways-in" "idle"
        "How you sign in"
        "The list shows what you can change here. Remove what you no longer use. It's good to have two ways, in case you lose one."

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
        "On your phone or computer, choose the Wi-Fi network. Then enter your username and this password. If you lose a device, make a new password here. It replaces the old one."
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

    /// For the crab that moves about on the page. `after_success`: the page says that something was
    /// done or saved, and the server knows that it was.
    pub(crate) fn visit(self, after_success: bool) -> Visit {
        const ADD_PASSKEY: &str = "#passkeys .k-empty button, #passkeys .k-add button, #attested-passkeys .k-empty button, #attested-passkeys .k-add button";
        const PASSKEYS: &str = "#passkeys .k-card, #attested-passkeys .k-card, #password .k-card";
        use Situation::{Explain, Happened, Scene, Warning};

        let (situation, task, about, near, short) = match self {
            Moment::RulesConflict => (
                Warning,
                false,
                "#credentialUpdateDynamicSection > .k-note.bad",
                "",
                "You did nothing wrong. Tell your administrator what this page says.",
            ),
            Moment::PasskeyUnchecked => (
                Warning,
                false,
                ADD_PASSKEY,
                "#credentialUpdateDynamicSection > .k-note.bad",
                "Your device has to check that it's really you. Turn on a PIN, a fingerprint or your face, then try again.",
            ),
            Moment::NothingYet => (
                Scene,
                false,
                "#passkeys .k-empty button, #attested-passkeys .k-empty button, #password .k-rows button",
                PASSKEYS,
                "With a passkey, your phone or computer becomes your key. You can also choose a password.",
            ),
            Moment::PasskeyNeeded => (
                Explain,
                false,
                ADD_PASSKEY,
                "",
                "Your phone or computer becomes your key, so there's no password to steal. Your device shows you what to do.",
            ),
            Moment::GeneratedPassword => (
                Explain,
                false,
                "#password .k-head button",
                "#password .k-card, #passkeys .k-card, #attested-passkeys .k-card",
                "Delete the generated password, then add a passkey: your phone or computer becomes your key.",
            ),
            Moment::CodeNeeded => (
                Explain,
                false,
                "#password .k-add button",
                "",
                "Add an app on your phone that shows a short code. You then need both to sign in.",
            ),
            Moment::PasswordNeeded => (
                Explain,
                false,
                "#password .k-rows button",
                "",
                "No device for passkeys is approved here yet. So set a password. If the page asks for an app, add that too.",
            ),
            Moment::Unsaved => (
                Happened,
                true,
                "#unsaved-changes .btn-primary",
                "",
                "Your changes don't count until you save them. If the list is right, choose Save changes.",
            ),
            Moment::GettingBackIn => (
                Scene,
                false,
                ADD_PASSKEY,
                "",
                "Add a new way to sign in, such as a passkey. If you lost a device, remove it from the list too.",
            ),
            Moment::FirstPasskey => (
                Explain,
                false,
                ADD_PASSKEY,
                "",
                "Your phone or computer becomes your key, so there's no password to steal. Choose Add passkey to make one.",
            ),
            Moment::SecondPasskey => (
                Explain,
                false,
                ADD_PASSKEY,
                "",
                "With a passkey on a second device, you can still sign in if you lose the first.",
            ),
            Moment::BackupCodes => (
                Explain,
                false,
                "",
                "#password .k-card",
                "They get you in when you don't have your phone. Type one in place of the code from the app.",
            ),
            Moment::WaysIn => (
                Scene,
                false,
                "",
                PASSKEYS,
                "The list shows what you can change here. Remove what you no longer use.",
            ),
            // Once there is a passkey, this button is gone, and the message with it.
            Moment::AddPasskey => (
                Scene,
                true,
                "#passkeyNamingSafariBtn",
                "",
                "It may ask for a PIN, a fingerprint or your face. This site never gets them.",
            ),
            Moment::AddApprovedPasskey => (
                Scene,
                true,
                "#passkeyNamingSafariBtn",
                "",
                "Often that's a security key, a small stick that you plug in. Not sure? Ask your administrator.",
            ),
            Moment::NewPassword => (
                Scene,
                true,
                "#new-password",
                "",
                "Take four words that have nothing to do with each other. That's easy to remember and hard to guess.",
            ),
            Moment::AddApp => (
                Scene,
                true,
                "#totpInfo .k-qr",
                "",
                "It's an app on your phone that shows a short code. No app yet? Ask your administrator which one to use.",
            ),
            Moment::AddSshKey => (
                Scene,
                true,
                "#key-content",
                "",
                "It can let you log in to servers without typing your password. Nobody asked you for one? Then skip it.",
            ),
            Moment::UnixPassword => (
                Scene,
                true,
                "#new-password",
                "",
                "It's for logging in to servers that run Linux. Choose a different one from the password you use here.",
            ),
            Moment::TimeIsUp => (
                Warning,
                false,
                "#credentials-gone .btn",
                "",
                "Changes that you don't save are only kept for a short time. What you saved before is still there.",
            ),
            Moment::ProfileLocked => (
                Explain,
                false,
                "#main > .k-note .btn",
                "",
                "So that somebody who finds your computer open can't change your details. Choose Unlock to edit.",
            ),
            Moment::ProfileReadOnly => (
                Explain,
                false,
                "",
                "#main > .k-card",
                "That's because of how you're signed in now. Is something here wrong? Ask your administrator to correct it.",
            ),
            Moment::ProfileEdit => (
                Explain,
                false,
                "#persondisplayname",
                "",
                "Colleagues and apps see your display name. You can check everything before it's saved.",
            ),
            Moment::ProfileReview => (
                Scene,
                true,
                "#main .k-actions .btn-primary",
                "#main .k-card",
                "You see the new version first, and then what it was before. If it's right, choose Save changes.",
            ),
            Moment::WifiNone => (
                Explain,
                false,
                "#radiusUpdateDynamicSection .btn-primary",
                "",
                "With a separate one, your phone doesn't have to store the password you sign in with.",
            ),
            Moment::Wifi => (
                Explain,
                false,
                "#wifi-password",
                "",
                "Choose the Wi-Fi network on your phone or computer. Then enter your username and this password.",
            ),
            Moment::AddDevice => (
                Explain,
                false,
                "#intentInfo .k-qr",
                "",
                "Point your phone's camera at the square code. Keep it to yourself: whoever has it can add their own key.",
            ),
        };
        let visit = Visit {
            situation,
            task,
            about,
            near,
            title: self.text().title,
            short,
            cheer: false,
        };
        match self.success().filter(|_| after_success) {
            Some(words) => {
                let (title, short) = words.unwrap_or((visit.title, visit.short));
                Visit {
                    situation: Happened,
                    title,
                    short,
                    cheer: true,
                    ..visit
                }
            }
            None => visit,
        }
    }

    /// Is this a good message after something went well? With words of its own, where those that
    /// explain the page would not follow from what happened.
    fn success(self) -> Option<Option<(&'static str, &'static str)>> {
        const SAVED: &str = "Your changes are saved";
        match self {
            // They already say what comes next.
            Moment::SecondPasskey | Moment::Wifi => Some(None),
            Moment::FirstPasskey => Some(Some((
                SAVED,
                "A passkey is a good next step: your phone or computer becomes your key. Choose Add passkey to make one.",
            ))),
            Moment::BackupCodes | Moment::WaysIn => Some(Some((
                SAVED,
                "They count from now on. The list shows what you can change here.",
            ))),
            Moment::ProfileEdit | Moment::ProfileLocked => Some(Some((
                SAVED,
                "Some apps only show your new details after you sign in to them again.",
            ))),
            _ => None,
        }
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

    const JARGON: &[&str] = &[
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
    ];

    #[test]
    fn the_bubble_has_few_and_plain_words() {
        for moment in Moment::ALL {
            for after_success in [false, true] {
                let visit = moment.visit(after_success);
                let Visit { title, short, .. } = visit;
                assert!(title.len() <= 40, "{moment:?}: {title}");
                assert!(short.len() <= 112, "{moment:?}: {}: {short}", short.len());
                assert!(short.ends_with('.'), "{moment:?}: {short}");
                for sentence in short.split_inclusive(['.', '?', ':']) {
                    let words = sentence.split_whitespace().count();
                    assert!(words <= 22, "{moment:?}: {words} words: {sentence}");
                }
                let all = format!("{title} {short}").to_lowercase();
                for jargon in JARGON {
                    assert!(!all.contains(jargon), "{moment:?}: {jargon}");
                }
                // It does not know where the bubble is.
                for place in ["below", "above", "beside"] {
                    assert!(!all.contains(place), "{moment:?}: {place}");
                }
                assert!(
                    !visit.about.is_empty() || !visit.near.is_empty(),
                    "{moment:?} belongs to something on the page"
                );
            }
        }
        for call in CALLS {
            assert!(call.len() <= 16 && call.ends_with('!'), "{call}");
        }
    }

    /// What the person may not change is not on the page. So a message never says how many there are,
    /// or that the list is complete.
    #[test]
    fn it_does_not_claim_to_know_everything() {
        for moment in Moment::ALL {
            let Text { title, message, .. } = moment.text();
            let (visit, after) = (moment.visit(false), moment.visit(true));
            for words in [title, message, visit.short, after.title, after.short] {
                let words = words.to_lowercase();
                for claim in [
                    "everything you can",
                    "all your",
                    "you have one",
                    "you have no",
                    "only way",
                ] {
                    assert!(!words.contains(claim), "{moment:?}: {words}");
                }
            }
        }
    }

    #[test]
    fn it_only_cheers_when_something_went_well() {
        let mut cheers = Vec::new();
        for moment in Moment::ALL {
            let before = moment.visit(false);
            assert!(!before.cheer, "{moment:?}");
            let after = moment.visit(true);
            assert_eq!(after.cheer, moment.success().is_some());
            if after.cheer {
                assert_eq!(after.situation, Situation::Happened);
                assert_ne!(before.situation, Situation::Warning, "{moment:?}");
                cheers.push(*moment);
            } else {
                assert_eq!(after.situation, before.situation);
                assert_eq!(after.short, before.short);
            }
        }
        assert_eq!(
            cheers,
            [
                Moment::FirstPasskey,
                Moment::SecondPasskey,
                Moment::BackupCodes,
                Moment::WaysIn,
                Moment::ProfileLocked,
                Moment::ProfileEdit,
                Moment::Wifi,
            ]
        );
    }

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
            for jargon in JARGON {
                assert!(!all.contains(jargon), "{moment:?}: {jargon}");
            }
        }
    }
}
