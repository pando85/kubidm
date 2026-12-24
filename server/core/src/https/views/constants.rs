// pub(crate) enum UiMessage {
//     UnlockEdit,
// }
//
// impl std::fmt::Display for UiMessage {
//     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
//         match self {
//             UiMessage::UnlockEdit => write!(f, "Unlock Edit 🔒"),
//         }
//     }
// }

pub(crate) enum Urls {
    Apps,
    CredReset,
    EnrolDevice,
    Profile,
    UpdateCredentials,
    Oauth2Resume,
    Login,
    Ui,
    WellKnownChangePassword,
    WellKnownPasskeyEndpoints,
    Radius,
    Recover,
    Signup,
    Admin,
    Decisions,
    // Kubidm: the access reviews, next to the access requests.
    Reviews,
    // Kubidm: the groups of the signed in person.
    Access,
    Logout,
}

impl AsRef<str> for Urls {
    fn as_ref(&self) -> &str {
        match self {
            Self::Apps => "/ui/apps",
            Self::CredReset => "/ui/reset",
            Self::EnrolDevice => "/ui/enrol",
            Self::Profile => "/ui/profile",
            Self::UpdateCredentials => "/ui/update_credentials",
            Self::Oauth2Resume => "/ui/oauth2/resume",
            Self::Login => "/ui/login",
            Self::Ui => "/ui",
            Self::WellKnownChangePassword => "/.well-known/change-password",
            Self::WellKnownPasskeyEndpoints => "/.well-known/passkey-endpoints",
            Self::Radius => "/ui/radius",
            Self::Recover => "/ui/recover",
            Self::Signup => "/ui/signup",
            Self::Admin => "/ui/admin/persons",
            Self::Decisions => "/ui/decisions",
            Self::Reviews => "/ui/decisions/reviews",
            Self::Access => "/ui/access",
            Self::Logout => "/ui/logout",
        }
    }
}

impl std::fmt::Display for Urls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_ref())
    }
}
