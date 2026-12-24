//! Kubidm: the words for each cause, and what the pages must not say.

use super::*;
use crate::https::views::login::Oauth2Ctx;

const CAUSES: [SignInCause; 9] = [
    SignInCause::BrokenRules,
    SignInCause::AccountState,
    SignInCause::Time,
    SignInCause::Network,
    SignInCause::SessionPending,
    SignInCause::Credential(CredentialType::Mfa),
    SignInCause::Credential(CredentialType::Passkey),
    SignInCause::Credential(CredentialType::AttestedPasskey),
    SignInCause::AuthAge,
];

fn auth_req(query: &str) -> AuthorisationRequest {
    serde_urlencoded::from_str(query).expect("Not an authorisation request")
}

fn page(cause: SignInCause) -> String {
    let auth_req = auth_req(
        "client_id=wiki&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fwiki.example.com%2F",
    );
    SignInDeniedView::new(
        kubidmd_lib::server::DomainInfo::new_test().read(),
        Uuid::new_v4(),
        cause,
        &auth_req,
    )
    .render()
    .expect("Failed to render")
}

#[test]
fn every_cause_has_a_page_of_its_own() {
    let mut statements = Vec::new();
    for cause in CAUSES {
        let html = page(cause);
        for once in ["<h1", "<main", "<header", "<footer", "k-band"] {
            assert_eq!(html.matches(once).count(), 1, "{cause:?} {once}");
        }
        assert_eq!(html.matches("btn btn-primary").count(), 1, "{cause:?}");
        assert!(html.contains(Urls::Apps.as_ref()), "{cause:?}");
        // The guide with the crab is not on the pages of the sign-in.
        assert!(!html.contains("data-guide"), "{cause:?}");
        assert!(!html.contains("crab"), "{cause:?}");
        // The stable names of the reasons are for the log.
        for name in [
            "invalid_policy",
            "account_state",
            "credential_type_minimum",
            "max_auth_age",
            "source_cidr",
            "time_window",
            "policy",
        ] {
            assert!(!html.contains(name), "{cause:?} {name}");
        }
        assert!(!statements.contains(&words(cause).statement), "{cause:?}");
        statements.push(words(cause).statement);
    }
}

#[test]
fn asking_again_is_offered_unless_it_can_not_help() {
    for cause in CAUSES {
        assert_eq!(
            page(cause).contains(r#"href="/ui/oauth2?"#),
            cause != SignInCause::BrokenRules,
            "{cause:?}"
        );
    }
    assert!(page(SignInCause::BrokenRules).contains("Tell the people who manage this app."));
}

#[test]
fn the_way_to_a_stronger_sign_in() {
    let add = format!(r#"href="{}""#, Urls::UpdateCredentials);
    let passkey = page(SignInCause::Credential(CredentialType::Passkey));
    assert!(passkey.contains("This app needs a passkey</h1>"));
    assert!(passkey.contains("Add a passkey</a>"));
    assert!(passkey.contains(&add));
    assert!(page(SignInCause::Credential(CredentialType::Mfa)).contains(&add));
    // A new passkey would not be an approved one.
    assert!(!page(SignInCause::Credential(CredentialType::AttestedPasskey)).contains(&add));
}

#[test]
fn the_request_stays_the_same() {
    let query = "response_type=code&client_id=wiki&state=st%26te+1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fwiki.example.com%2Fcb%3Fa%3Db&scope=email+openid&nonce=n1&max_age=300&prompt=consent&acr_values=urn%3Akubidm%3Aacr%3Amfa&own=x";
    let before = auth_req(query);
    let url = request_url(&before).expect("No address");
    let after = auth_req(url.strip_prefix("/ui/oauth2?").expect("Another address"));
    let json = |auth_req: &AuthorisationRequest| {
        serde_json::to_value(auth_req).expect("Failed to serialise")
    };
    assert_eq!(json(&before), json(&after));
    assert_eq!(after.max_age, Some(300));
    assert_eq!(after.state.as_deref(), Some("st&te 1"));
    assert!(after.unknown_keys.contains_key("own"));
}

#[test]
fn the_sign_in_page_says_what_is_needed() {
    let html = |error| {
        LoginView {
            display_ctx: LoginDisplayCtx {
                domain_info: kubidmd_lib::server::DomainInfo::new_test().read(),
                reauth: None,
                oauth2: Some(Oauth2Ctx {
                    client_name: "Team Wiki".to_string(),
                }),
                error,
            },
            username: "ines.varga".to_string(),
            remember_me: false,
        }
        .render()
        .expect("Failed to render")
    };
    let button = r#"<button type="submit" name="mech" value="passkey""#;

    let passkey = html(Some(LoginError::TooWeak(CredentialType::Passkey)));
    assert!(passkey.contains("this app needs a passkey."));
    assert!(passkey.contains(r#"value="ines.varga""#));
    assert!(passkey.contains(button));
    assert!(passkey.contains("Sign in with a passkey</button>"));
    assert!(!passkey.contains("Continue</button>"));

    // More than one method is strong enough.
    let stronger = html(Some(LoginError::TooWeak(CredentialType::Mfa)));
    assert!(stronger.contains("this app needs a stronger sign-in."));
    assert!(!stronger.contains(button));
    assert!(stronger.contains("Continue</button>"));

    let usual = html(None);
    assert!(!usual.contains(button));
    assert!(!usual.contains("You are signed in"));
}
