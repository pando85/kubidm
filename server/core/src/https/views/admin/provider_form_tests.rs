use super::*;
use crate::https::views::admin::example::{
    assert_read_only, identity_provider, navbar, read_only_navbar, EVIL,
};

const SECRET: &str = "a-secret-that-nobody-sees";

fn draft_html(draft: Draft) -> String {
    FormView { draft }.render().expect("render")
}

/// A form for a new provider, as it is sent.
fn valid() -> ProviderForm {
    ProviderForm {
        seen: String::new(),
        client_secret: SECRET.to_string(),
        ..ProviderForm::of(&identity_provider(0))
    }
}

fn page(provider: Option<&DirectoryFederationDetail>, can_write: bool) -> FormPageView {
    FormPageView {
        navbar_ctx: navbar(Page::Provider("example_idp".to_string())),
        title: "Change",
        provider: provider.map(|detail| {
            (
                detail.shown.settings.name.clone(),
                path_of(&detail.shown.uuid),
            )
        }),
        is_allowed: true,
        can_write,
        redirect_address: "https://id.example.org/ui/login/oauth2_landing".to_string(),
        draft: Draft {
            provider: provider.map(|detail| detail.shown.uuid),
            form: provider.map(ProviderForm::of).unwrap_or_default(),
            problem: None,
        },
    }
}

#[test]
fn a_form_that_is_sent_back_changes_nothing() {
    let mut detail = identity_provider(2);
    // The browser makes one line of it.
    detail.shown.settings.description = Some("For the\npeople  of Example".to_string());
    // The command line tool takes a longer one.
    detail.shown.settings.display_name = Some("x".repeat(LONGEST_DISPLAY_NAME + 1));
    let before = &detail.shown.settings;
    let form = ProviderForm::of(&detail);
    assert_eq!(form.description, "For the people of Example");
    assert!(form.client_secret.is_empty());
    assert_eq!(form.entered(Some(before)).ok().as_ref(), Some(before));

    // As the browser sends it, and written in another way.
    let same = ProviderForm {
        name: " Example_IDP ".to_string(),
        scopes: "openid\r\n\r\n email \r\n".to_string(),
        issuer: " https://IDP.example.com ".to_string(),
        ..form
    };
    assert_eq!(same.entered(Some(before)).ok().as_ref(), Some(before));
}

#[test]
fn a_mistake_is_next_to_its_field() {
    assert!(valid().entered(None).is_ok());
    let with = |change: fn(&mut ProviderForm)| {
        let mut form = valid();
        change(&mut form);
        form
    };
    for (form, field, words) in [
        (
            with(|form| form.name = " ".to_string()),
            Field::Name,
            "Enter a name.",
        ),
        (
            with(|form| form.display_name = "x".repeat(LONGEST_DISPLAY_NAME + 1)),
            Field::DisplayName,
            "at most 50 characters",
        ),
        (
            with(|form| form.client_id = String::new()),
            Field::ClientId,
            "Enter a client ID.",
        ),
        (
            with(|form| form.client_secret = " ".to_string()),
            Field::ClientSecret,
            "Enter a client secret.",
        ),
        (
            with(|form| form.issuer = String::new()),
            Field::Issuer,
            "Enter an address.",
        ),
        (
            with(|form| form.authorisation_endpoint = "idp.example.com".to_string()),
            Field::AuthorisationEndpoint,
            "Enter a whole address",
        ),
        (
            with(|form| form.token_endpoint = "http://idp.example.com/token".to_string()),
            Field::TokenEndpoint,
            "has to start with https://",
        ),
        (
            with(|form| form.jwks_uri = "https://me:pw@idp.example.com/keys".to_string()),
            Field::JwksUri,
            "username or a password",
        ),
        (
            with(|form| form.jwks_uri = String::new()),
            Field::JwksUri,
            "Enter this address or the introspection endpoint.",
        ),
        (
            with(|form| {
                form.scopes = (0..=MOST_SCOPES)
                    .map(|number| format!("scope{number}\n"))
                    .collect();
            }),
            Field::Scopes,
            "Enter at most 50 lines.",
        ),
    ] {
        let problem = form.entered(None).expect_err(words);
        assert_eq!(problem.field, field);
        assert!(problem.words.contains(words), "{}", problem.words);
        // What was entered stays, but the server never sends the secret back.
        let page = draft_html(Draft {
            provider: None,
            form: form.clone(),
            problem: Some(problem),
        });
        assert_eq!(page.matches("k-err\"").count(), 1, "{page}");
        assert_eq!(page.matches("autofocus").count(), 1, "{page}");
        assert!(page.contains(&form.authorisation_endpoint));
        assert!(!page.contains(SECRET));
        // The browser keeps what was typed, unless that is what was wrong.
        assert_eq!(page.contains("hx-preserve"), field != Field::ClientSecret);
    }
    // One of the two ways to check who signs in is enough.
    let introspects = with(|form| {
        form.introspection_endpoint = std::mem::take(&mut form.jwks_uri);
    });
    assert!(introspects.entered(None).is_ok());
}

#[test]
fn a_change_has_no_secret() {
    let detail = identity_provider(2);
    let shown = page(Some(&detail), true).render().expect("render");
    assert!(!shown.contains("client_secret"));
    assert!(shown
        .contains(r#"hx-post="/ui/api/admin/provider/00000000-0000-0000-0000-000000000061/edit""#));
    assert!(shown.contains(r#"name="seen" value="5ee6""#));
    assert!(!shown.contains("Only add a provider that you trust"));

    let shown = page(None, true).render().expect("render");
    assert!(shown.contains(r#"name="client_secret" type="password""#));
    assert!(shown.contains(r#"hx-post="/ui/api/admin/provider/create""#));
    assert!(shown.contains("Only add a provider that you trust"));
    assert!(shown.contains("https://id.example.org/ui/login/oauth2_landing"));
}

#[test]
fn what_the_server_refuses_is_next_to_its_field() {
    let form = valid();
    let syntax = |attr: Attribute| {
        OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attr.to_string()))
    };
    for (err, field) in [
        (
            OperationError::AttributeUniqueness(vec![Attribute::Name]),
            Some(Field::Name),
        ),
        (syntax(Attribute::Name), Some(Field::Name)),
        (
            syntax(Attribute::OAuth2DisplayName),
            Some(Field::DisplayName),
        ),
        (syntax(Attribute::OAuth2RequestScopes), Some(Field::Scopes)),
        (syntax(Attribute::Mail), None),
        (OperationError::AccessDenied, None),
    ] {
        assert_eq!(Problem::of(&err, &form).map(|problem| problem.field), field);
    }
}

#[test]
fn the_form_is_only_there_for_who_can_send_it() {
    let detail = identity_provider(2);
    let shown = page(Some(&detail), false).render().expect("render");
    assert!(shown.contains("/ui/unlock") && !shown.contains("hx-post"));

    let stranger = FormPageView {
        is_allowed: false,
        ..page(Some(&detail), true)
    };
    let shown = stranger.render().expect("render");
    assert!(shown.contains("idm_oauth2_client_admins") && !shown.contains("hx-post"));

    let locked = FormPageView {
        navbar_ctx: read_only_navbar(Page::Provider("example_idp".to_string())),
        ..page(Some(&detail), false)
    };
    assert_read_only(&locked.render().expect("render"));
}

#[test]
fn what_was_entered_is_text_and_not_markup() {
    let form = ProviderForm {
        name: EVIL.to_string(),
        display_name: EVIL.to_string(),
        description: EVIL.to_string(),
        client_id: EVIL.to_string(),
        issuer: EVIL.to_string(),
        scopes: format!("</textarea>{EVIL}"),
        ..valid()
    };
    let page = draft_html(Draft {
        provider: None,
        problem: Some(Problem::new(Field::Name, EVIL)),
        form,
    });
    assert!(!page.contains("<script>alert"));
}
