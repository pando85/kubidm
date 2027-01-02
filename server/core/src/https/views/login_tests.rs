//! Kubidm: what each page of the sign-in contains.

use super::*;

const EVIL: &str = r#""><script>alert(1)</script>"#;

fn ctx() -> LoginDisplayCtx {
    LoginDisplayCtx {
        domain_info: kubidmd_lib::server::DomainInfo::new_test().read(),
        reauth: None,
        oauth2: None,
        error: None,
    }
}

fn reauth(purpose: ReauthPurpose) -> LoginDisplayCtx {
    LoginDisplayCtx {
        reauth: Some(Reauth {
            username: "ines.varga@idm.example.com".to_string(),
            purpose,
        }),
        ..ctx()
    }
}

fn step(who: &str) -> SignInStep {
    SignInStep {
        who: Some(who.to_string()),
        ..Default::default()
    }
}

/// Every step after the username, by the address of its form.
fn steps(display_ctx: &LoginDisplayCtx, step: &SignInStep) -> Vec<(&'static str, String)> {
    let webauthn = |passkey| LoginWebauthnView {
        display_ctx: display_ctx.clone(),
        step: step.clone(),
        passkey,
        challenge: "Y2hhbGxlbmdl".to_string(),
    };
    let render = |view: &dyn askama::DynTemplate| view.dyn_render().expect("Failed to render");
    vec![
        (
            "/ui/login/mech_choose",
            render(&LoginMechView {
                display_ctx: display_ctx.clone(),
                step: step.clone(),
                mechs: vec![
                    mech(AuthMech::Passkey, true),
                    mech(AuthMech::PasswordTotp, false),
                ],
            }),
        ),
        ("/ui/login/passkey", render(&webauthn(true))),
        ("/ui/login/seckey", render(&webauthn(false))),
        (
            "/ui/login/totp",
            render(&LoginTotpView {
                display_ctx: display_ctx.clone(),
                step: step.clone(),
                totp: String::new(),
                errors: LoginTotpError::None,
            }),
        ),
        (
            "/ui/login/backup_code",
            render(&LoginBackupCodeView {
                display_ctx: display_ctx.clone(),
                step: step.clone(),
            }),
        ),
        (
            "/ui/login/pw",
            render(&LoginPasswordView {
                display_ctx: display_ctx.clone(),
                step: step.clone(),
                password: String::new(),
            }),
        ),
    ]
}

fn mech(name: AuthMech, first: bool) -> Mech<'static> {
    let (title, help) = method_text(&name);
    Mech {
        value: name.to_value(),
        title,
        help,
        name,
        autofocus: first,
    }
}

fn login_page(display_ctx: LoginDisplayCtx, username: &str) -> String {
    login_page_with(display_ctx, username, &[])
}

/// The page with the button of each of these providers.
fn login_page_with(display_ctx: LoginDisplayCtx, username: &str, names: &[&str]) -> String {
    LoginView {
        display_ctx,
        username: username.to_string(),
        remember_me: true,
        providers: names
            .iter()
            .zip(1..)
            .map(|(name, number)| SignInProvider {
                uuid: Uuid::from_u128(number),
                display_name: name.to_string(),
            })
            .collect(),
    }
    .render()
    .expect("Failed to render")
}

/// The attributes of the one element with this id.
fn element<'a>(html: &'a str, id: &str) -> &'a str {
    let id = format!(r#"id="{id}""#);
    assert_eq!(html.matches(&id).count(), 1, "{id}: {html}");
    let at = html.find(&id).expect("No such element");
    let start = html[..at].rfind('<').expect("No start");
    let end = at + html[at..].find('>').expect("No end");
    &html[start..end]
}

fn assert_has(html: &str, id: &str, attributes: &[&str]) {
    let element = element(html, id);
    for attribute in attributes {
        assert!(element.contains(attribute), "{attribute}: {element}");
    }
}

#[test]
fn every_page_has_one_heading_and_one_form() {
    let mut pages = steps(&ctx(), &step("ines.varga"));
    pages.push(("/ui/login/begin", login_page(ctx(), "")));
    for (action, html) in pages {
        for once in ["<h1", "<main", "<header", "<footer", "k-band"] {
            assert_eq!(html.matches(once).count(), 1, "{action} {once}");
        }
        let forms = html.matches(&format!(r#"action="{action}""#)).count();
        assert_eq!(forms, if action.ends_with("choose") { 2 } else { 1 });
        let focused = html.split_whitespace().filter(|w| *w == "autofocus");
        assert_eq!(focused.count(), 1, "{action}");
        // Nothing of the guided mode is left, whatever the setting.
        assert!(!html.contains("data-guide"), "{action}");
        assert!(!html.contains("crab"), "{action}");
    }
}

#[test]
fn username_page_has_a_button_for_each_provider() {
    let none = login_page(ctx(), "");
    assert!(!none.contains("/ui/login/provider"));
    assert!(!none.contains("k-choice"));

    let html = login_page_with(ctx(), "", &["Example Corp", EVIL]);
    assert!(html.contains("<b>Sign in with Example Corp</b>"));
    assert!(!html.contains(EVIL));
    for number in 1..=2 {
        let provider = Uuid::from_u128(number);
        let button = format!(r#"<button type="submit" name="provider" value="{provider}""#);
        assert_eq!(html.matches(&button).count(), 1, "{html}");
    }
    // They are not in the form of the username: the Enter key there must not lead to a provider.
    let username_form = html
        .split_once(r#"action="/ui/login/begin""#)
        .and_then(|(_, after)| after.split_once("</form>"))
        .map(|(form, after)| (form, after.contains(r#"action="/ui/login/provider""#)))
        .expect("No form");
    assert!(!username_form.0.contains("provider"));
    assert!(username_form.1);
    let focused = html.split_whitespace().filter(|w| *w == "autofocus");
    assert_eq!(focused.count(), 1);
}

#[test]
fn answers_of_a_provider() {
    let answer = |query: &str| -> AuthCredential {
        serde_urlencoded::from_str::<Oauth2AuthorisationResponse>(query)
            .expect("Not read")
            .into()
    };
    assert!(matches!(
        answer("code=c&state=s&iss=https%3A%2F%2Fidp.example.com&session_state=x"),
        AuthCredential::OAuth2AuthorisationResponse { code, state: Some(state), iss: Some(iss) }
            if code == "c" && state == "s" && iss == "https://idp.example.com"
    ));
    // An empty error is none.
    assert!(matches!(
        answer("error=&code=c&state=s"),
        AuthCredential::OAuth2AuthorisationResponse { code, state: Some(state), iss: None }
            if code == "c" && state == "s"
    ));
    assert!(matches!(
        answer("error=access_denied&error_description=No&state=s"),
        AuthCredential::OAuth2AuthorisationRefused { error, state: Some(state) }
            if error == "access_denied" && state == "s"
    ));
    // An error is never taken for a success.
    for query in ["error=x&code=c&state=s", "error=&state=s", "state=s", ""] {
        assert!(matches!(
            answer(query),
            AuthCredential::OAuth2AuthorisationRefused { .. }
        ));
    }
}

#[test]
fn username_page_has_the_fields_that_password_managers_use() {
    let html = login_page(ctx(), "ines.varga");
    assert_has(
        &html,
        "username",
        &[
            r#"name="username""#,
            r#"autocomplete="username""#,
            r#"value="ines.varga""#,
            "autofocus",
            "required",
        ],
    );
    assert_has(
        &html,
        "password",
        &[
            r#"name="password""#,
            r#"type="password""#,
            r#"autocomplete="current-password""#,
            "d-none",
        ],
    );
    assert_has(
        &html,
        "totp",
        &[
            r#"name="totp""#,
            r#"inputmode="numeric""#,
            r#"autocomplete="one-time-code""#,
            "d-none",
        ],
    );
    assert_has(
        &html,
        "remember_me_check",
        &[r#"name="remember_me""#, r#"value="1""#, "checked"],
    );
    assert!(html.contains(r#"<label for="username""#));
    // Both are off by default.
    assert!(!html.contains(Urls::Recover.as_ref()));
    assert!(!html.contains(Urls::Signup.as_ref()));
}

#[test]
fn code_and_password_pages_have_the_fields_that_password_managers_use() {
    for (action, html) in steps(&ctx(), &step("ines.varga")) {
        match action {
            "/ui/login/totp" => {
                assert_has(
                    &html,
                    "totp",
                    &[
                        r#"name="totp""#,
                        r#"inputmode="numeric""#,
                        r#"autocomplete="one-time-code""#,
                        "autofocus",
                        "required",
                    ],
                );
                assert_has(
                    &html,
                    "password",
                    &[
                        r#"name="password""#,
                        r#"autocomplete="current-password""#,
                        "d-none",
                    ],
                );
            }
            "/ui/login/pw" => assert_has(
                &html,
                "password",
                &[
                    r#"name="password""#,
                    r#"type="password""#,
                    r#"autocomplete="current-password""#,
                    "autofocus",
                    "required",
                ],
            ),
            "/ui/login/backup_code" => assert_has(
                &html,
                "backupcode",
                &[r#"name="backupcode""#, "autofocus", "required"],
            ),
            "/ui/login/passkey" | "/ui/login/seckey" => {
                assert_has(&html, "cred", &[r#"name="cred""#, "hidden"]);
                assert_has(
                    &html,
                    "cred-form",
                    &[r#"data-challenge="Y2hhbGxlbmdl""#, r#"method="POST""#],
                );
                assert!(html.contains("Try again"));
            }
            _ => {
                assert!(html.contains(r#"name="mech" value="passkey""#));
                assert!(html.contains(r#"name="mech" value="passwordmfa""#));
                assert_eq!(html.matches("Recommended").count(), 1);
            }
        }
    }
}

#[test]
fn names_are_escaped() {
    let mut pages: Vec<String> = steps(&ctx(), &step(EVIL).choice(true, true))
        .into_iter()
        .map(|(_, html)| html)
        .collect();
    let oauth2 = reauth(ReauthPurpose::OAuth2 {
        client_name: EVIL.to_string(),
    });
    pages.extend(
        steps(&oauth2, &step(EVIL))
            .into_iter()
            .map(|(_, html)| html),
    );
    pages.push(login_page(
        LoginDisplayCtx {
            oauth2: Some(Oauth2Ctx {
                client_name: EVIL.to_string(),
            }),
            error: Some(LoginError::InvalidUsername),
            ..ctx()
        },
        EVIL,
    ));
    for html in pages {
        assert!(!html.contains("<script>alert"), "{html}");
        assert!(html.contains("&#60;script&#62;alert(1)"), "{html}");
    }
}

#[test]
fn unknown_username_is_tied_to_the_field() {
    let html = login_page(
        LoginDisplayCtx {
            error: Some(LoginError::InvalidUsername),
            ..ctx()
        },
        "nobody",
    );
    assert_has(
        &html,
        "username",
        &[
            r#"aria-invalid="true""#,
            r#"aria-describedby="username-error""#,
            "autofocus",
        ],
    );
    assert_has(&html, "username-error", &[r#"role="alert""#]);
    assert!(!html.contains("k-note"));
}

#[test]
fn ended_sessions_are_not_an_error_of_the_field() {
    for (error, text) in [
        (LoginError::SessionExpired, "Your session has ended."),
        (LoginError::Gone, "We could not continue this sign-in."),
    ] {
        let html = login_page(
            LoginDisplayCtx {
                error: Some(error),
                ..ctx()
            },
            "ines.varga",
        );
        assert!(html.contains(text));
        assert!(html.contains(r#"<div class="k-note wait" role="alert">"#));
        assert!(!html.contains("aria-invalid"));
    }
}

#[tokio::test]
async fn a_sign_in_that_is_gone_starts_again() {
    let page = |response: Response| async {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("Failed to read the page");
        String::from_utf8(body.to_vec()).expect("Not text")
    };
    let session_context = SessionContext {
        username: "ines.varga".to_string(),
        remember_me: true,
        ..Default::default()
    };
    let client = ClientAuthInfo::new(Source::Internal, None, None, None, None);
    let provider = SignInProvider {
        uuid: Uuid::from_u128(1),
        display_name: "Example".to_string(),
    };
    let html = page(sign_in_gone(
        || vec![provider],
        ctx(),
        session_context,
        &client,
        Uuid::new_v4(),
    ))
    .await;
    assert!(html.contains("We could not continue this sign-in."));
    assert_has(&html, "username", &[r#"value="ines.varga""#]);
    assert_has(&html, "remember_me_check", &["checked"]);
    assert!(html.contains("Sign in with Example"));
}

#[test]
fn codes_that_are_not_numbers() {
    for (typed, expected) in [
        ("48l207", Some("You typed the letter l.")),
        ("123 456", Some("without spaces")),
        ("123-456", Some("only numbers")),
        ("99999999999", Some("too long")),
    ] {
        let error = LoginTotpError::Syntax {
            typed: typed.to_string(),
        };
        let text = error.text();
        assert!(
            text.as_deref()
                .is_some_and(|text| expected.is_some_and(|e| text.contains(e))),
            "{typed}: {text:?}"
        );
    }
    assert_eq!(LoginTotpError::None.text(), None);

    let html = LoginTotpView {
        display_ctx: ctx(),
        step: step("ines.varga"),
        totp: "48l207".to_string(),
        errors: LoginTotpError::Syntax {
            typed: "48l207".to_string(),
        },
    }
    .render()
    .expect("Failed to render");
    assert_has(
        &html,
        "totp",
        &[
            r#"aria-invalid="true""#,
            r#"aria-describedby="totp-error""#,
            r#"value="48l207""#,
            "autofocus",
        ],
    );
    assert_has(&html, "totp-error", &[r#"role="alert""#]);
}

/// An account with one method never saw a list of methods. The page does not say whether there
/// are more, as it did not before.
#[test]
fn another_method_is_offered_only_after_a_choice() {
    for (action, html) in steps(&ctx(), &step("ines.varga")) {
        assert!(!html.contains("another method"), "{action}");
        assert!(html.contains("Change account"), "{action}");
    }
    for (action, html) in steps(&ctx(), &step("ines.varga").choice(true, true)) {
        if action == "/ui/login/mech_choose" {
            continue;
        }
        assert!(html.contains("Use another method</button>"), "{action}");
        assert!(html.contains(r#"<form action="/ui/login/begin" method="post">"#));
        assert!(html.contains(r#"<input type="hidden" name="username" value="ines.varga" />"#));
        assert!(html.contains(r#"<input type="hidden" name="remember_me" value="1" />"#));
    }
}

#[test]
fn a_confirmation_says_what_it_is_for() {
    let confirming = SignInStep {
        confirming: true,
        ..step("ines.varga")
    };
    let app = ReauthPurpose::OAuth2 {
        client_name: "Team Wiki".to_string(),
    };
    for (purpose, texts, back) in [
        (
            ReauthPurpose::ProfileSettings,
            ["Confirm that you are still ", "change your profile"],
            Urls::Profile,
        ),
        (
            ReauthPurpose::Decision("an access request"),
            ["Confirm that you are still ", "decide on an access request"],
            Urls::Decisions,
        ),
        (
            app,
            ["Confirm that you are still ", "Team Wiki</span></h1>"],
            Urls::Apps,
        ),
    ] {
        for (action, html) in steps(&reauth(purpose.clone()), &confirming) {
            for text in texts {
                assert!(html.contains(text), "{action}: {text}");
            }
            assert!(html.contains(&format!(r#"<a href="{back}">"#)), "{action}");
            assert!(!html.contains("Change account"), "{action}");
        }
    }
}

/// The choice of a method decides what a page shows and nothing else, so it stays out of the
/// signed cookie.
#[test]
fn the_cookie_has_no_new_fields() {
    let context = SessionContext {
        chosen: true,
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_string(&context).expect("Failed to serialise"),
        r#"{"u":"","r":false}"#
    );
}

/// Any site can link to the page that unlocks, with any address in the `Referer` header.
#[test]
fn unlocking_only_returns_to_a_page_of_this_server() {
    let back = |referer: Option<&str>| {
        let mut headers = HeaderMap::new();
        if let Some(referer) = referer {
            headers.insert("Referer", referer.parse().expect("Not a header value"));
        }
        return_path_after_unlocking(&headers)
    };
    for (from, path) in [
        ("/ui/admin/persons", "/ui/admin/persons"),
        ("/ui/profile", "/ui/profile"),
        (
            "/ui/admin/person/1/view?done=added",
            "/ui/admin/person/1/view",
        ),
        // A list keeps the search and the page, and nothing else.
        ("/ui/admin/persons?q=ivo", "/ui/admin/persons?q=ivo"),
        (
            "/ui/admin/groups?page=2&done=deleted&x=1&q=it#top",
            "/ui/admin/groups?q=it&page=2",
        ),
        ("/ui/admin/oauth2?q=&page=3", "/ui/admin/oauth2?page=3"),
        ("/ui/admin/oauth2?q=&page=-1", "/ui/admin/oauth2"),
        ("/ui/admin/groups?q=a&q=b", "/ui/admin/groups?q=a"),
        // What was searched for stays one value.
        (
            "/ui/admin/persons?q=a%26done%3Dadded%0D%0A%23%22%3Cb%3E+%C3%B1",
            "/ui/admin/persons?q=a%26done%3Dadded%0D%0A%23%22%3Cb%3E+%C3%B1",
        ),
        // Other pages have no search.
        (
            "/ui/admin/scim_targets?q=ivo&page=2",
            "/ui/admin/scim_targets",
        ),
        ("/ui/profile?q=ivo", "/ui/profile"),
        ("/ui/profile/diff", "/ui/profile"),
        ("/ui/profile/diff?q=ivo", "/ui/profile"),
    ] {
        // The path alone, and it is one of ours, whoever sends it.
        for origin in ["https://idm.example.com:8443", "https://evil.example.com"] {
            assert_eq!(back(Some(&format!("{origin}{from}"))), path, "{from}");
        }
    }
    // Every page with a link to unlock.
    for path in [
        "/ui/profile",
        "/ui/admin/persons",
        "/ui/admin/person/new",
        "/ui/admin/person/1/view",
        "/ui/admin/groups",
        "/ui/admin/group/new",
        "/ui/admin/group/new/rule",
        "/ui/admin/group/1/rule",
        "/ui/admin/group/1/view",
        "/ui/admin/group/1/edit",
        "/ui/admin/oauth2",
        "/ui/admin/oauth2/new",
        "/ui/admin/oauth2/1/view",
        "/ui/admin/delegation/new",
        "/ui/admin/delegation/1/view",
        "/ui/admin/scim_targets",
        "/ui/admin/scim_target/1/view",
    ] {
        let referer = format!("https://idm.example.com{path}");
        assert_eq!(back(Some(&referer)), path);
    }
    // It has to fit into a cookie.
    let long = "a".repeat(5000);
    let list = "https://idm.example.com/ui/admin/persons";
    assert_eq!(back(Some(&format!("{list}?q={long}"))), "/ui/admin/persons");
    assert_eq!(back(Some(&format!("{list}/{long}"))), "/ui/apps");

    for referer in [
        // A browser takes what follows as the name of a server.
        "https://evil.example.com//evil.example.com/ui/admin/",
        "https://evil.example.com///evil.example.com",
        "https://evil.example.com/\\evil.example.com/",
        "//evil.example.com/ui/admin/",
        "/\\evil.example.com",
        "https://evil.example.com",
        // These have no link to unlock, and some do something when they are opened.
        "https://idm.example.com/ui/logout",
        "https://idm.example.com/ui/admin/../logout",
        "https://idm.example.com/ui/admin/%2e%2e/logout",
        "https://idm.example.com/ui/login",
        "https://idm.example.com/ui/unlock",
        "https://idm.example.com/ui/oauth2?client_id=x",
        "https://idm.example.com/ui/oauth2/resume",
        "https://idm.example.com/ui/reset?token=x",
        "https://idm.example.com/ui/profile/",
        "https://idm.example.com/ui/profile/diff/x",
        "https://idm.example.com/ui/administrator",
        "https://idm.example.com/",
        "https://idm.example.com/v1/auth",
        "javascript:alert(1)",
        "data:text/html,/ui/admin/",
        "ui/admin/persons",
        "",
    ] {
        assert_eq!(back(Some(referer)), "/ui/apps", "{referer}");
    }
    assert_eq!(back(None), "/ui/apps");
}
