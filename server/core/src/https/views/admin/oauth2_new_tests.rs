use super::*;
use crate::https::views::admin::example::{navbar, EVIL};

fn filled() -> NewClientForm {
    NewClientForm {
        display_name: " Team Wiki ".to_string(),
        name: " wiki ".to_string(),
        client_type: NewClientType::Confidential,
        landing: "https://wiki.example.com".to_string(),
        redirects: "https://wiki.example.com/callback\r\n\r\n app://wiki \r\n".to_string(),
        group: "editors".to_string(),
        scopes: "openid  email".to_string(),
    }
}

fn problem(change: impl FnOnce(&mut NewClientForm)) -> (Field, String) {
    let mut form = filled();
    change(&mut form);
    let problem = NewClient::try_from(&form).expect_err("no problem");
    (problem.field, problem.words)
}

fn form_html(form: NewClientForm, problem: Option<Problem>) -> String {
    NewClientFormView {
        draft: Draft { form, problem },
    }
    .render()
    .expect("render")
}

#[test]
fn what_the_server_gets() {
    let client = NewClient::try_from(&filled()).expect("client");
    assert_eq!(
        client.classes()[2].to_string(),
        EntryClass::OAuth2ResourceServerBasic.to_string()
    );
    let group = Uuid::from_u128(9);
    let attrs = client.entry(Some(group)).attrs;
    assert_eq!(attrs[&Attribute::Name], "wiki");
    assert_eq!(attrs[&Attribute::DisplayName], "Team Wiki");
    assert_eq!(
        attrs[&Attribute::OAuth2RsOrigin],
        serde_json::json!(["https://wiki.example.com/callback", "app://wiki"])
    );
    assert_eq!(
        attrs[&Attribute::OAuth2RsScopeMap],
        serde_json::json!([{ "groupUuid": group, "scopes": ["openid", "email"] }])
    );

    // Only what is needed.
    let form = NewClientForm {
        client_type: NewClientType::Public,
        redirects: String::new(),
        group: " ".to_string(),
        scopes: USUAL_SCOPES.to_string(),
        ..filled()
    };
    let client = NewClient::try_from(&form).expect("client");
    assert_eq!(client.group, None);
    assert_eq!(
        client.classes()[2].to_string(),
        EntryClass::OAuth2ResourceServerPublic.to_string()
    );
    let attrs = client.entry(None).attrs;
    assert!(!attrs.contains_key(&Attribute::OAuth2RsOrigin));
    assert!(!attrs.contains_key(&Attribute::OAuth2RsScopeMap));
}

#[test]
fn mistakes() {
    let blank = || " ".to_string();
    assert_eq!(
        problem(|form| form.display_name = blank()).0,
        Field::DisplayName
    );
    assert_eq!(problem(|form| form.name = blank()).0, Field::Name);
    assert_eq!(problem(|form| form.scopes = blank()).0, Field::Scopes);
    // Scopes for nobody.
    assert_eq!(problem(|form| form.group = blank()).0, Field::Group);
    for landing in [
        "",
        "wiki.example.com",
        "javascript:alert(1)",
        "app://wiki",
        "https://",
    ] {
        let found = problem(|form| form.landing = landing.to_string());
        assert_eq!(found.0, Field::Landing, "{landing}");
    }
    for (redirects, words) in [
        ("https://a.example.com\n/callback", "/callback is not"),
        ("data:text/html,x", "data:text/html,x is not"),
        ("JaVaScript:alert(1)", "JaVaScript:alert(1) is not"),
        ("file:///etc/passwd", "file:///etc/passwd is not"),
        // The app would send these with https://, and never match.
        ("localhost:3000/callback", "localhost:3000/callback is not"),
        ("LOCALHOST:/callback", "LOCALHOST:/callback is not"),
        ("wiki.example.com:8443/x", "wiki.example.com:8443/x is not"),
        ("wiki:8443/x", "wiki:8443/x is not"),
        (
            "http://wiki.example.com/x",
            "http://wiki.example.com/x has to",
        ),
    ] {
        let found = problem(|form| form.redirects = redirects.to_string());
        assert_eq!(found.0, Field::Redirects, "{redirects}");
        assert!(found.1.starts_with(words), "{}", found.1);
    }
}

/// As in `idm/oauth2.rs`: `http` only works if no address has `https`, or for this device.
#[test]
fn addresses_without_https() {
    for (landing, redirects) in [
        ("http://wiki.lan", "http://wiki.lan/callback"),
        ("https://wiki.example.com", "http://localhost:8080/callback"),
        ("https://wiki.example.com", "http://127.0.0.1/callback"),
        ("https://wiki.example.com", "http://[::1]/callback"),
        // Of apps
        ("https://wiki.example.com", "com.example.app:/callback"),
        ("https://wiki.example.com", "wiki://callback"),
    ] {
        let form = NewClientForm {
            landing: landing.to_string(),
            redirects: redirects.to_string(),
            ..filled()
        };
        assert!(NewClient::try_from(&form).is_ok(), "{redirects}");
    }
}

#[test]
fn errors_of_the_server() {
    let of = |err| Problem::of(&err, &filled()).map(|problem| (problem.field, problem.words));
    let taken = OperationError::AttributeUniqueness(vec![Attribute::Name]);
    assert_eq!(
        of(taken),
        Some((Field::Name, "Another entry already uses wiki.".to_string()))
    );
    for (attr, field) in [
        (Attribute::Name, Field::Name),
        (Attribute::DisplayName, Field::DisplayName),
        (Attribute::OAuth2RsScopeMap, Field::Scopes),
    ] {
        let err =
            OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attr.to_string()));
        assert_eq!(of(err).map(|(field, _)| field), Some(field));
    }
    assert_eq!(of(OperationError::AccessDenied), None);
    // Nothing was there that could be gone.
    let unseen = refusal(&OperationError::NoMatchingEntries);
    assert_ne!(
        unseen,
        Refusal::from_error(&OperationError::NoMatchingEntries)
    );
}

#[test]
fn who_gets_the_form() {
    let page = |may_create, privileged| {
        NewClientView {
            navbar_ctx: navbar(Page::Client("Add an OAuth2 client".to_string())),
            may_create,
            privileged,
            draft: Draft::default(),
        }
        .render()
        .expect("render")
    };
    let form = page(true, true);
    assert!(form.contains("hx-post") && form.contains("value=\"openid profile email\""));
    assert_eq!(form.matches(" autofocus").count(), 1);
    for (may_create, privileged) in [(true, false), (false, true), (false, false)] {
        let html = page(may_create, privileged);
        assert!(!html.contains("hx-post"));
        assert_eq!(html.contains("href=\"/ui/unlock\""), may_create);
    }
}

#[test]
fn the_form_keeps_what_was_entered() {
    for field in [
        Field::DisplayName,
        Field::Name,
        Field::Landing,
        Field::Redirects,
        Field::Group,
        Field::Scopes,
    ] {
        let evil = || format!("{EVIL}</textarea>");
        let form = NewClientForm {
            display_name: evil(),
            name: evil(),
            client_type: NewClientType::Public,
            landing: evil(),
            redirects: evil(),
            group: evil(),
            scopes: evil(),
        };
        let html = form_html(form, Some(Problem::new(field, evil())));
        assert!(!html.contains("<script>alert"), "{html}");
        assert_eq!(html.matches("</textarea>").count(), 1);
        assert_eq!(html.matches("&#60;script&#62;").count(), 7, "{field:?}");
        assert_eq!(html.matches(" autofocus").count(), 1, "{field:?}");
        assert_eq!(html.matches("aria-invalid").count(), 1, "{field:?}");
        assert!(html.contains("value=\"public\" aria-describedby=\"type-public-help\" checked"));
    }
}
