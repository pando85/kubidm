//! Kubidm: what the pages of "My account" say, and what happens when the server no longer has the
//! unsaved changes. The credential update session itself is in `reset.rs`.

use super::{
    band::Band,
    constants::Urls,
    cookies,
    guide::{self, TipView},
    guide_texts::Moment,
    navbar::NavbarCtx,
};
use crate::https::{
    branding::site,
    extractors::{DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    Extension,
};
use axum_extra::extract::CookieJar;
use axum_htmx::{HxLocation, HxReselect, HxReswap, HxRetarget, SwapOption, HX_PUSH_URL};
use kubidm_proto::internal::{
    CUCredState, CUExtPortal, CURegWarning, CUSessionToken, CUStatus, CredentialDetail,
    CredentialDetailType, OperationError, COOKIE_CU_SESSION_TOKEN,
};
use kubidmd_lib::idm::authentication::ClientAuthInfo;
use kubidmd_lib_bindings::session::PrivilegeDecision;
use serde::Deserialize;
use std::fmt::Display;

/// How long the server keeps unsaved changes: `MAXIMUM_CRED_UPDATE_TTL` in `kubidmd_lib`. The
/// server decides; the page only uses it to say in time that the changes are gone.
const SAVE_WITHIN_SECONDS: u64 = 15 * 60;

/// The part of the page that htmx replaces after each change.
const EDITOR: &str = "#credentialUpdateDynamicSection";

/// `?saved` on the page that follows after saving. The page removes it from the address.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct SavedParam {
    saved: Option<String>,
}

impl SavedParam {
    pub(super) fn is_set(&self) -> bool {
        self.saved.is_some()
    }
}

pub(super) struct SshKey {
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) hash: String,
    pub(super) comment: Option<String>,
}

/// The credentials of an account, with the changes that are not saved yet.
#[derive(Template, WebTemplate)]
#[template(path = "credentials_update_partial.html")]
pub(super) struct Editor {
    status: CUStatus,
    /// The new sentence for the band, when only this part of the page is replaced.
    band: Option<Band>,
    /// The page says that the changes were saved.
    saved: bool,
}

impl Editor {
    /// For a whole page, which has its own band.
    pub(super) fn new(status: CUStatus) -> Self {
        Editor {
            status,
            band: None,
            saved: false,
        }
    }

    /// For the answer to a change.
    pub(super) fn update(status: CUStatus) -> Self {
        let mut editor = Self::new(status);
        editor.band = Some(editor.say(Band::bare(site())));
        editor
    }

    /// What the account can do now, or what it needs first.
    pub(super) fn say(&self, band: Band) -> Band {
        let CUStatus { warnings, .. } = &self.status;
        if let Some(needed) = self.needed() {
            let band = match needed {
                Needed::Support => band.text("Your credentials ").strong("cannot be saved"),
                // A passkey beside a password without codes would not be enough.
                Needed::Passkey | Needed::Password if self.lacks_only_codes() => band
                    .text("Add an ")
                    .strong("authenticator app")
                    .text(" before you save"),
                Needed::Passkey => band
                    .text("Add a ")
                    .strong("passkey")
                    .text(" before you save"),
                Needed::Password => band
                    .text("Set a ")
                    .strong("password")
                    .text(" before you save"),
                Needed::Any => band.text("Add ").strong("a way to sign in"),
            };
            return if warnings.contains(&CURegWarning::MfaRequired) {
                band.note("Your organisation does not allow a password alone.")
            } else {
                band
            };
        }
        if self.status.has_pending_changes {
            return band
                .text("Your changes are ")
                .strong("not saved")
                .text(" yet");
        }
        let password = match self.status.primary.as_ref().map(|cred| &cred.type_) {
            Some(CredentialDetailType::Password) => Some("password"),
            Some(CredentialDetailType::GeneratedPassword) => Some("generated password"),
            Some(CredentialDetailType::PasswordMfa(..)) => Some("password and code"),
            Some(CredentialDetailType::Passkey(_)) => Some("security key"),
            None => None,
        };
        match (self.passkeys_count() > 0, password) {
            (true, Some(password)) => band
                .text("You can sign in with a ")
                .strong("passkey")
                .text(", or with a ")
                .strong(password),
            (true, None) => band.text("You can sign in with a ").strong("passkey"),
            (false, Some(password)) => band.text("You can sign in with a ").strong(password),
            // The server does not say what it holds for credentials that this person may not edit.
            (false, None) => band.text("Your ").strong("credentials"),
        }
    }

    /// Would the password be allowed with an authenticator app?
    fn lacks_only_codes(&self) -> bool {
        self.status.warnings.contains(&CURegWarning::MfaRequired)
            && matches!(
                self.status.primary.as_ref().map(|cred| &cred.type_),
                Some(CredentialDetailType::Password)
            )
    }

    fn passkeys_count(&self) -> usize {
        self.status.passkeys.len() + self.status.attested_passkeys.len()
    }

    /// Is there only one way to sign in left? Then removing it needs a clearer question.
    fn is_last_way(&self) -> bool {
        self.passkeys_count() + usize::from(self.status.primary.is_some()) == 1
    }

    /// The question before something is removed.
    fn remove_text(&self, signs_in: bool) -> String {
        if signs_in && self.is_last_way() {
            "This is the only way to sign in to this account. You have to add another one before you can save. Until then nothing changes.".to_string()
        } else if signs_in {
            "It can't be used to sign in any more once you save.".to_string()
        } else {
            "It stops working once you save.".to_string()
        }
    }

    fn needed(&self) -> Option<Needed> {
        let CUStatus {
            can_commit,
            warnings,
            ..
        } = &self.status;
        if warnings.contains(&CURegWarning::Unsatisfiable) {
            return Some(Needed::Support);
        }
        if *can_commit {
            return None;
        }
        if self.no_device_is_approved() {
            return Some(
                if matches!(self.status.primary_state, CUCredState::Modifiable) {
                    Needed::Password
                } else {
                    Needed::Support
                },
            );
        }
        let password_possible = matches!(self.status.primary_state, CUCredState::Modifiable)
            && !warnings.contains(&CURegWarning::MfaRequired);
        Some(if password_possible {
            Needed::Any
        } else {
            Needed::Passkey
        })
    }

    /// Only approved devices may hold a passkey, and the list of them is empty. Nobody can add a
    /// passkey then. The server still saves everything else, if there is another way to sign in.
    fn no_device_is_approved(&self) -> bool {
        self.status
            .warnings
            .contains(&CURegWarning::WebauthnAttestationUnsatisfiable)
    }

    /// What to do before the changes can be saved.
    fn blocked(&self) -> Option<&'static str> {
        self.needed().map(|needed| match needed {
            Needed::Support => "The rules for this account contradict each other. Contact support.",
            Needed::Passkey
                if self
                    .status
                    .warnings
                    .contains(&CURegWarning::MfaRequired) =>
            {
                match self.status.primary.as_ref().map(|cred| &cred.type_) {
                    Some(CredentialDetailType::GeneratedPassword) => {
                        "Delete the generated password, and add a passkey, or a password with an authenticator app."
                    }
                    _ => "Add an authenticator app, or delete the password and add a passkey.",
                }
            }
            Needed::Password => match self.status.primary.as_ref().map(|cred| &cred.type_) {
                Some(CredentialDetailType::GeneratedPassword) => {
                    "Delete the generated password, then set a password and add an authenticator app."
                }
                Some(_) => "Add an authenticator app.",
                None => "Set a password.",
            },
            Needed::Passkey => "Add a passkey.",
            Needed::Any => "Add a passkey, or a password.",
        })
    }

    fn is_conflict(&self) -> bool {
        matches!(self.needed(), Some(Needed::Support))
    }

    fn passkey_unverified(&self) -> bool {
        self.status
            .warnings
            .contains(&CURegWarning::WebauthnUserVerificationRequired)
    }

    /// Which parts have changes that are not saved. The server knows no more than that.
    fn pending(&self) -> String {
        let CUStatus {
            passkeys_have_pending_changes,
            attested_passkeys_have_pending_changes,
            primary_has_pending_changes,
            unixcred_has_pending_changes,
            sshkeys_have_pending_changes,
            ..
        } = self.status;
        [
            (
                passkeys_have_pending_changes || attested_passkeys_have_pending_changes,
                "passkeys",
            ),
            (
                primary_has_pending_changes,
                "password and authenticator app",
            ),
            (unixcred_has_pending_changes, "UNIX password"),
            (sshkeys_have_pending_changes, "SSH keys"),
        ]
        .into_iter()
        .filter_map(|(pending, name)| pending.then_some(name))
        .collect::<Vec<_>>()
        .join(", ")
    }

    fn ssh_keys(&self) -> Vec<SshKey> {
        self.status
            .sshkeys
            .iter()
            .map(|(name, key)| SshKey {
                name: name.clone(),
                kind: key.key_type.short_name.to_string(),
                hash: key.fingerprint().hash,
                comment: key.comment.clone(),
            })
            .collect()
    }

    /// What the guide explains above the list: first what is in the way, then what comes next.
    /// The page itself says all of the former too.
    fn moment(&self, is_reset_link: bool) -> Option<Moment> {
        let status = &self.status;
        let may_add_passkey = status.passkeys_state == CUCredState::Modifiable;
        let may_add_any = may_add_passkey
            || status.attested_passkeys_state == CUCredState::Modifiable
            || status.primary_state == CUCredState::Modifiable;
        let backup_codes = matches!(
            status.primary.as_ref().map(|cred| &cred.type_),
            Some(CredentialDetailType::PasswordMfa(_, _, codes)) if *codes > 0
        );
        let has_generated_password = matches!(
            status.primary.as_ref().map(|cred| &cred.type_),
            Some(CredentialDetailType::GeneratedPassword)
        );
        Some(match self.needed() {
            Some(Needed::Support) => Moment::RulesConflict,
            _ if self.passkey_unverified() => Moment::PasskeyUnchecked,
            Some(Needed::Any) => Moment::NothingYet,
            Some(Needed::Passkey | Needed::Password) if self.lacks_only_codes() => {
                Moment::CodeNeeded
            }
            // The page says what to delete first.
            Some(Needed::Password) if has_generated_password => return None,
            Some(Needed::Password) => Moment::PasswordNeeded,
            Some(Needed::Passkey) if has_generated_password => Moment::GeneratedPassword,
            Some(Needed::Passkey) => Moment::PasskeyNeeded,
            None if status.has_pending_changes => Moment::Unsaved,
            None if is_reset_link && may_add_passkey => Moment::GettingBackIn,
            None if may_add_passkey && self.passkeys_count() == 0 => Moment::FirstPasskey,
            None if may_add_passkey && self.passkeys_count() == 1 => Moment::SecondPasskey,
            None if backup_codes => Moment::BackupCodes,
            None if may_add_any => Moment::WaysIn,
            None => return None,
        })
    }

    fn tip(&self) -> Option<TipView> {
        guide::tip_after(self.moment(guide::is_reset_link())?, self.saved)
    }

    fn save_within_seconds(&self) -> u64 {
        SAVE_WITHIN_SECONDS
    }
}

enum Needed {
    /// No credential is allowed, or can be: only an administrator can help.
    Support,
    Passkey,
    /// A passkey would do too, but nobody can add one.
    Password,
    Any,
}

/// The credentials page of someone who is signed in.
#[derive(Template, WebTemplate)]
#[template(path = "credentials_status.html")]
pub(super) struct CredentialsPage {
    navbar_ctx: NavbarCtx,
    /// Whose credentials these are, if a reset link for someone else was opened.
    other: Option<String>,
    saved: bool,
    editor: Editor,
}

/// The credentials page behind a reset link, for someone who is not signed in.
#[derive(Template, WebTemplate)]
#[template(path = "credentials_reset.html")]
pub(super) struct ResetPage {
    band: Band,
    names: String,
    editor: Editor,
}

/// Display name and username of the account whose credentials are changed.
fn names(status: &CUStatus) -> String {
    let username = status.spn.split('@').next().unwrap_or_default();
    format!("{} ({username})", status.displayname)
}

impl CredentialsPage {
    pub(super) fn new(
        navbar_ctx: NavbarCtx,
        signed_in: &ClientAuthInfo,
        status: CUStatus,
        saved: bool,
    ) -> Self {
        let is_own = signed_in
            .pre_validated_session_metadata()
            .is_ok_and(|session| session.spn == status.spn);
        let other = (!is_own).then(|| names(&status));
        let mut editor = Editor::new(status);
        editor.saved = saved;
        let navbar_ctx = if is_own {
            navbar_ctx.say(|band| editor.say(band))
        } else {
            navbar_ctx.say(|band| band.text("The credentials of ").strong("another account"))
        };
        CredentialsPage {
            navbar_ctx,
            other,
            saved,
            editor,
        }
    }
}

impl ResetPage {
    pub(super) fn new(domain_info: &DomainInfoRead, status: CUStatus) -> Self {
        let names = names(&status);
        let editor = Editor::new(status);
        ResetPage {
            band: editor.say(Band::new(domain_info)),
            names,
            editor,
        }
    }
}

/// Where to go after a credential update session: back to the credentials if that is possible
/// without confirming again, else to the profile.
pub(super) fn after_session(signed_in: &ClientAuthInfo, saved: bool) -> String {
    let may_edit = signed_in
        .pre_validated_session_metadata()
        .is_ok_and(|session| matches!(session.privilege_decision(), PrivilegeDecision::Proceed));
    let page = if may_edit {
        Urls::UpdateCredentials
    } else {
        Urls::Profile
    };
    format!("{page}{}", if saved { "?saved" } else { "" })
}

/// Why an SSH key was not accepted, in words for the page.
pub(super) fn ssh_key_error(err: &OperationError) -> String {
    match err {
        OperationError::InvalidLabel => {
            "Use up to 64 letters and digits. Spaces and @ _ - . work too, but not at the start."
        }
        OperationError::DuplicateLabel => "You already have a key with this name. Choose another.",
        OperationError::DuplicateKey => "This key is already in your list.",
        _ => "This is not an SSH public key.",
    }
    .to_string()
}

/// Sends the browser on, from a script or from a plain form or link.
pub(super) fn go_to(is_htmx: bool, location: &str) -> Response {
    if is_htmx {
        (HxLocation::from(location), "").into_response()
    } else {
        Redirect::to(location).into_response()
    }
}

/// The server no longer has the changes.
#[derive(Template, WebTemplate)]
#[template(path = "credentials_gone.html")]
struct GonePartial {
    is_signed_in: bool,
}

/// The requests of the credentials page need the credential update session of its cookie. If that
/// is gone, for example because it took too long, say so in the page, in place of the answer.
pub(super) async fn session_gone_layer(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    jar: CookieJar,
    request: Request,
    next: Next,
) -> Response {
    // Who asks can be read only once from a request, and the request itself needs it.
    let (parts, body) = request.into_parts();
    let mut same_parts = parts.clone();
    let mut response = next.run(Request::from_parts(parts, body)).await;
    if response.status().is_success() || response.status() == StatusCode::UNPROCESSABLE_ENTITY {
        // These addresses are steps, not pages. Loading this one again shows the unsaved changes.
        if let Some(address) = response.headers_mut().get_mut(HX_PUSH_URL) {
            *address = HeaderValue::from_static("/ui/reset");
        }
        return response;
    }

    let gone = match jar.get(COOKIE_CU_SESSION_TOKEN) {
        None => true,
        Some(cookie) => {
            let token = CUSessionToken {
                token: cookie.value().to_string(),
            };
            matches!(
                state
                    .qe_r_ref
                    .handle_idmcredentialupdatestatus(token, kopid.eventid)
                    .await,
                Err(OperationError::SessionExpired
                    | OperationError::InvalidSessionState
                    | OperationError::InvalidState)
            )
        }
    };
    if !gone {
        return response;
    }

    let is_signed_in =
        match VerifiedClientInformation::from_request_parts(&mut same_parts, &state).await {
            Ok(VerifiedClientInformation(client_auth_info)) => state
                .qe_r_ref
                .handle_auth_valid(client_auth_info, kopid.eventid)
                .await
                .is_ok(),
            Err(_) => false,
        };
    (
        cookies::destroy(jar, COOKIE_CU_SESSION_TOKEN, &state),
        HxRetarget(EDITOR.to_string()),
        HxReselect(EDITOR.to_string()),
        HxReswap(SwapOption::OuterHtml),
        GonePartial { is_signed_in },
    )
        .into_response()
}

/// Kubidm: `name` for the sentence of the profile page.
pub(super) fn say_name(band: Band, name: impl Display) -> Band {
    band.text("Colleagues and apps see you as ")
        .strong(name.to_string())
}

/// The reset link was revoked.
#[derive(Template, WebTemplate)]
#[template(path = "credentials_revoked.html")]
pub(super) struct RevokedView {
    pub(super) domain_info: DomainInfoRead,
}

impl RevokedView {
    fn band(&self) -> Band {
        Band::new(&self.domain_info)
            .text("The reset link ")
            .strong("no longer works")
            .focus()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubidm_proto::internal::{CURegState, PasskeyDetail};
    use std::collections::{BTreeMap, BTreeSet};
    use uuid::Uuid;

    const EVIL: &str = r#""><script>alert(1)</script>'{"#;

    fn status() -> CUStatus {
        CUStatus {
            spn: "ines.varga@idm.example.com".to_string(),
            displayname: "Ines Varga".to_string(),
            ext_cred_portal: CUExtPortal::None,
            mfaregstate: CURegState::None,
            can_commit: true,
            warnings: Vec::new(),
            dirty: false,
            primary: None,
            primary_state: CUCredState::Modifiable,
            passkeys: Vec::new(),
            passkeys_state: CUCredState::Modifiable,
            attested_passkeys: Vec::new(),
            attested_passkeys_state: CUCredState::DeleteOnly,
            attested_passkeys_allowed_devices: Vec::new(),
            unixcred: None,
            unixcred_state: CUCredState::Modifiable,
            sshkeys: BTreeMap::new(),
            sshkeys_state: CUCredState::Modifiable,
            has_pending_changes: false,
            primary_has_pending_changes: false,
            passkeys_have_pending_changes: false,
            attested_passkeys_have_pending_changes: false,
            unixcred_has_pending_changes: false,
            sshkeys_have_pending_changes: false,
            should_auto_commit_first_cred: false,
            should_auto_commit_passkey: false,
        }
    }

    fn primary(type_: CredentialDetailType) -> Option<CredentialDetail> {
        Some(CredentialDetail {
            uuid: Uuid::new_v4(),
            type_,
        })
    }

    fn mfa(name: &str, backup_codes: usize) -> Option<CredentialDetail> {
        primary(CredentialDetailType::PasswordMfa(
            vec![name.to_string()],
            Vec::new(),
            backup_codes,
        ))
    }

    fn passkey(tag: &str) -> PasskeyDetail {
        PasskeyDetail {
            uuid: Uuid::new_v4(),
            tag: tag.to_string(),
        }
    }

    fn nobody() -> ClientAuthInfo {
        ClientAuthInfo::new(
            kubidmd_lib::prelude::Source::Internal,
            None,
            None,
            None,
            None,
        )
    }

    fn page(status: CUStatus) -> String {
        Editor::new(status).render().expect("Failed to render")
    }

    /// The sentence, without its marks.
    fn sentence(status: CUStatus) -> String {
        let band = Editor::new(status).say(Band::bare(site()));
        let words = band.statement.iter().map(|part| match part {
            super::super::band::Part::Text(text) | super::super::band::Part::Strong(text) => {
                text.to_string()
            }
            super::super::band::Part::Name { name, .. } => name.clone(),
        });
        words.collect()
    }

    #[test]
    fn sentence_says_how_to_sign_in() {
        for (passkeys, primary, expected) in [
            (1, None, "You can sign in with a passkey"),
            (
                2,
                mfa("Pixel 8", 0),
                "You can sign in with a passkey, or with a password and code",
            ),
            (
                0,
                primary(CredentialDetailType::Password),
                "You can sign in with a password",
            ),
            (
                0,
                primary(CredentialDetailType::GeneratedPassword),
                "You can sign in with a generated password",
            ),
            (0, None, "Your credentials"),
        ] {
            let status = CUStatus {
                passkeys: (0..passkeys).map(|_| passkey("iPhone")).collect(),
                primary,
                ..status()
            };
            assert_eq!(sentence(status), expected);
        }
    }

    #[test]
    fn unsaved_changes_are_named_and_can_be_saved() {
        let html = page(status());
        assert!(!html.contains("k-savebar"));
        // Only the layers in guide_choice.rs bring the guide to a page.
        assert!(!html.contains("guide"), "{html}");
        assert_eq!(
            Editor::new(status()).moment(false),
            Some(Moment::FirstPasskey)
        );

        let status = CUStatus {
            passkeys: vec![passkey("iPhone")],
            has_pending_changes: true,
            passkeys_have_pending_changes: true,
            sshkeys_have_pending_changes: true,
            ..status()
        };
        let html = page(status.clone());
        assert!(html.contains(r#"id="unsaved-changes""#));
        assert!(html.contains("<b>Not saved yet:</b> passkeys, SSH keys."));
        assert!(html.contains("lost if you leave, or after 15 minutes"));
        assert_eq!(html.matches("Not saved yet</span>").count(), 2);
        assert!(!html.contains(" disabled"));
        assert!(html.contains(r#"data-seconds="900""#));
        assert_eq!(sentence(status), "Your changes are not saved yet");
    }

    #[test]
    fn policy_blocks_saving_and_says_what_is_missing() {
        for (warning, primary, primary_state, what, said, moment) in [
            (
                CURegWarning::MfaRequired,
                primary(CredentialDetailType::Password),
                CUCredState::Modifiable,
                "Add an authenticator app, or delete the password and add a passkey.",
                "Add an authenticator app before you save",
                Moment::CodeNeeded,
            ),
            (
                CURegWarning::MfaRequired,
                primary(CredentialDetailType::GeneratedPassword),
                CUCredState::Modifiable,
                "Delete the generated password",
                "Add a passkey before you save",
                Moment::GeneratedPassword,
            ),
            (
                CURegWarning::PasskeyRequired,
                None,
                CUCredState::PolicyDeny,
                "Add a passkey.",
                "Add a passkey before you save",
                Moment::PasskeyNeeded,
            ),
            (
                CURegWarning::NoValidCredentials,
                None,
                CUCredState::Modifiable,
                "Add a passkey, or a password.",
                "Add a way to sign in",
                Moment::NothingYet,
            ),
            (
                CURegWarning::Unsatisfiable,
                None,
                CUCredState::PolicyDeny,
                "Contact support.",
                "Your credentials cannot be saved",
                Moment::RulesConflict,
            ),
        ] {
            let status = CUStatus {
                can_commit: false,
                warnings: vec![warning.clone()],
                primary,
                primary_state,
                ..status()
            };
            assert_eq!(Editor::new(status.clone()).moment(false), Some(moment));
            let html = page(status.clone());
            assert!(html.contains(what), "{warning:?}: {html}");
            assert!(!html.contains("k-savebar"), "{warning:?}");
            assert_eq!(sentence(status.clone()), said);

            let html = page(CUStatus {
                has_pending_changes: true,
                primary_has_pending_changes: true,
                ..status
            });
            assert!(html.contains("<b>You cannot save yet.</b>"), "{warning:?}");
            assert!(html.contains(r#"aria-describedby="unsaved-text" disabled>Save changes"#));
        }
    }

    /// The server saves whatever else is changed, as long as there is a way to sign in: see
    /// `CredentialUpdateSession::can_commit`.
    #[test]
    fn no_approved_device_only_rules_out_passkeys() {
        let nothing = CUStatus {
            warnings: vec![CURegWarning::WebauthnAttestationUnsatisfiable],
            passkeys_state: CUCredState::PolicyDeny,
            attested_passkeys_state: CUCredState::Modifiable,
            ..status()
        };
        // The account has a password, and the rules allow that.
        let with_password = CUStatus {
            primary: primary(CredentialDetailType::Password),
            has_pending_changes: true,
            sshkeys_have_pending_changes: true,
            ..nothing.clone()
        };
        let html = page(with_password.clone());
        assert!(!html.contains("You cannot save"), "{html}");
        assert!(!html.contains(" disabled"));
        assert!(html.contains("Your organisation has not approved any devices yet"));
        // It would fail.
        assert!(!html.contains(r#"value="Attested""#));
        assert_eq!(sentence(with_password), "Your changes are not saved yet");

        // It has nothing, and only an administrator can help if a password is not allowed.
        for (primary_state, what, moment) in [
            (
                CUCredState::Modifiable,
                "Set a password.",
                Moment::PasswordNeeded,
            ),
            (
                CUCredState::PolicyDeny,
                "Contact support.",
                Moment::RulesConflict,
            ),
        ] {
            let status = CUStatus {
                can_commit: false,
                warnings: vec![
                    CURegWarning::WebauthnAttestationUnsatisfiable,
                    CURegWarning::NoValidCredentials,
                ],
                primary_state,
                ..nothing.clone()
            };
            let html = page(status.clone());
            assert!(html.contains(what), "{html}");
            assert!(!html.contains("Add a passkey"));
            assert_eq!(Editor::new(status).moment(false), Some(moment));
        }
    }

    #[test]
    fn only_what_may_be_changed_has_buttons() {
        let html = page(CUStatus {
            passkeys_state: CUCredState::PolicyDeny,
            primary_state: CUCredState::AccessDeny,
            unixcred_state: CUCredState::AccessDeny,
            sshkeys_state: CUCredState::AccessDeny,
            ..status()
        });
        assert!(!html.contains("<button"), "{html}");
        assert!(html.contains("Only an administrator can change these."));
        assert!(!html.contains("UNIX password"));
        assert!(!html.contains("SSH keys"));

        let html = page(CUStatus {
            primary_state: CUCredState::PolicyDeny,
            ..status()
        });
        assert!(html.contains("Your organisation does not allow these for this account."));

        // Approved devices only: the names of the devices, and no other passkeys.
        let html = page(CUStatus {
            passkeys_state: CUCredState::PolicyDeny,
            attested_passkeys_state: CUCredState::Modifiable,
            attested_passkeys_allowed_devices: vec!["Key A".to_string(), "Key B".to_string()],
            ..status()
        });
        assert!(html.contains("that your organisation approved: Key A, Key B."));
        assert!(html.contains(r#"name="class" value="Attested""#));
        assert!(!html.contains(r#"name="class" value="Any""#));

        // Left over from an older policy: remove, but not add.
        let html = page(CUStatus {
            attested_passkeys: vec![passkey("Old key")],
            ..status()
        });
        assert!(html.contains("Old key"));
        assert!(!html.contains(r#"value="Attested""#));

        let url = url::Url::parse("https://hr.example.com/?a=1&b=2").expect("a url");
        let html = page(CUStatus {
            ext_cred_portal: CUExtPortal::Some(url),
            ..status()
        });
        assert!(html.contains(r#"href="https://hr.example.com/?a=1&#38;b=2""#));
        let html = page(CUStatus {
            ext_cred_portal: CUExtPortal::Hidden,
            ..status()
        });
        assert!(html.contains("Another system manages this account."));
    }

    #[test]
    fn every_removal_asks_and_the_last_way_to_sign_in_asks_harder() {
        let last = "This is the only way to sign in to this account.";
        let both = CUStatus {
            passkeys: vec![passkey("iPhone")],
            primary: mfa("Pixel 8", 3),
            unixcred: primary(CredentialDetailType::Password),
            ..status()
        };
        let html = page(both.clone());
        assert!(!html.contains(last));
        for action in [
            "/ui/api/remove_passkey",
            "/ui/api/remove_totp",
            "/ui/api/delete_alt_creds",
            "/ui/api/delete_unixcred",
        ] {
            let (_, form) = html.split_once(action).expect(action);
            let (form, _) = form.split_once('>').expect(action);
            assert!(form.contains("hx-confirm=\""), "{action}");
            assert!(form.contains("data-confirm-title=\""), "{action}");
        }
        assert!(html.contains("3 left."));

        for status in [
            CUStatus {
                primary: None,
                ..both.clone()
            },
            CUStatus {
                passkeys: Vec::new(),
                ..both
            },
        ] {
            assert_eq!(page(status).matches(last).count(), 1);
        }
    }

    #[test]
    fn names_are_text() {
        let html = page(CUStatus {
            passkeys: vec![passkey(EVIL)],
            attested_passkeys: vec![passkey(EVIL)],
            attested_passkeys_state: CUCredState::Modifiable,
            attested_passkeys_allowed_devices: vec![EVIL.to_string()],
            primary: primary(CredentialDetailType::PasswordMfa(
                vec![EVIL.to_string()],
                vec![EVIL.to_string()],
                0,
            )),
            ..status()
        });
        assert!(!html.contains("<script"), "{html}");
        // The name is the value of a field, not part of a script or JSON.
        assert!(html.contains(
            r#"name="name" value="&#34;&#62;&#60;script&#62;alert(1)&#60;/script&#62;&#39;{""#
        ));
        assert!(!html.contains("hx-vals"));

        let html = ResetPage::new(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
            CUStatus {
                displayname: EVIL.to_string(),
                ..status()
            },
        )
        .render()
        .expect("Failed to render");
        assert!(!html.contains("<script>alert"));
        for once in [
            "<h1",
            "<main",
            "<header",
            "<footer",
            "id=\"confirm-dialog\"",
        ] {
            assert_eq!(html.matches(once).count(), 1, "{once}");
        }
        // htmx must not keep these pages in the storage of the browser.
        assert!(html.contains(r#"hx-history="false""#));
        assert!(!html.contains("aria-label=\"Main\""));
    }

    #[test]
    fn answers_replace_the_sentence_too() {
        let html = Editor::update(status()).render().expect("render");
        assert!(
            html.contains(
                r#"<div hx-swap-oob="innerHTML:.k-say"><h1>Your <b>credentials</b></h1>"#
            ),
            "{html}"
        );
        assert!(!page(status()).contains("hx-swap-oob"));
    }

    #[test]
    fn someone_elses_credentials_are_marked() {
        let domain_info = kubidmd_lib::server::DomainInfo::new_test().read();
        let navbar_ctx = NavbarCtx::from_parts(
            &domain_info,
            &BTreeSet::new(),
            "tom@idm.example.com",
            super::super::navbar::Page::Credentials,
            0,
        );
        // No valid session, so it is not the owner of these credentials.
        let html = CredentialsPage::new(navbar_ctx, &nobody(), status(), false)
            .render()
            .expect("render");
        assert!(html.contains("<b>These are not your credentials.</b>"));
        assert!(html.contains("Ines Varga (ines.varga)"));
        assert!(!html.contains("You can sign in"));
    }

    #[test]
    fn gone_says_how_to_go_on() {
        let render = |is_signed_in| GonePartial { is_signed_in }.render().expect("render");
        assert!(render(true).contains(r#"href="/ui/update_credentials""#));
        let html = render(false);
        assert!(html.contains(r#"href="/ui/reset""#));
        assert!(html.contains("open your reset link again"));
        assert!(html.contains(r#"id="credentialUpdateDynamicSection""#));
    }
}
