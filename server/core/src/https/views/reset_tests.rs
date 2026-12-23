//! Kubidm: what each step of the credentials page contains, and the pages for reset links.

use super::*;

const EVIL: &str = r#""><script>alert(1)</script>"#;

fn domain_info() -> DomainInfoRead {
    kubidmd_lib::server::DomainInfo::new_test().read()
}

fn render(view: &dyn askama::DynTemplate) -> String {
    view.dyn_render().expect("Failed to render")
}

/// The element with this id, without its content.
fn element<'a>(html: &'a str, id: &str) -> &'a str {
    let id = format!(r#"id="{id}""#);
    assert_eq!(html.matches(&id).count(), 1, "{id}: {html}");
    let at = html.find(&id).expect("No such element");
    let start = html[..at].rfind('<').expect("No start");
    let end = at + html[at..].find('>').expect("No end");
    &html[start..end]
}

#[test]
fn password_fields_for_password_managers() {
    for (action, failed, fine) in [
        (
            "/ui/reset/add_password",
            render(&AddPasswordPartial {
                warnings: vec![PasswordFeedback::BadListed],
                pwd_equal: false,
            }),
            render(&AddPasswordPartial::from(PwdCheckResult::Ok)),
        ),
        (
            "/ui/reset/set_unixcred",
            render(&SetUnixCredPartial {
                warnings: vec![PasswordFeedback::BadListed],
                pwd_equal: false,
            }),
            render(&SetUnixCredPartial::from(PwdCheckResult::Ok)),
        ),
    ] {
        for html in [&failed, &fine] {
            assert!(html.contains(&format!(r#"hx-post="{action}""#)));
            assert!(html.contains(r#"<input hidden type="text" autocomplete="username" />"#));
            for (id, name) in [
                ("new-password", "new_password"),
                ("new-password-check", "new_password_check"),
            ] {
                let field = element(html, id);
                assert!(field.contains(&format!(r#"name="{name}""#)), "{field}");
                assert!(field.contains(r#"autocomplete="new-password""#));
                assert!(field.contains(r#"type="password""#));
                assert!(!field.contains("value="));
                assert!(html.contains(&format!(r#"<label for="{id}""#)));
            }
        }
        for id in ["new-password", "new-password-check"] {
            assert!(element(&failed, id).contains(r#"aria-invalid="true""#));
            assert!(!element(&fine, id).contains("aria-invalid"));
        }
        assert!(failed.contains(&PasswordFeedback::BadListed.to_string()));
        assert!(failed.contains(r#"<p class="k-err"><svg"#));
        assert!(fine.contains(r#"<p class="k-err" hidden>"#));
    }
}

#[test]
fn authenticator_app_step_escapes_and_ties_errors() {
    let partial = |totp_init, name: &str, check| {
        render(&AddTotpPartial {
            totp_init,
            totp_name: name.to_string(),
            totp_value: String::new(),
            check,
        })
    };
    let init = TotpInit {
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        qr_code_svg: "<svg></svg>".to_string(),
        steps: 30,
        digits: 6,
        algo: TotpAlgo::Sha256,
        uri: format!("otpauth://totp/{EVIL}?a=1&b=2"),
    };
    let html = partial(Some(init), "", TotpCheck::default());
    assert!(!html.contains("<script"));
    assert!(html.contains("?a=1&#38;b=2</span>"));
    assert!(html.contains(r#"data-copy="totp-secret""#));
    assert!(element(&html, "new-totp-check").contains(r#"autocomplete="one-time-code""#));
    assert!(!html.contains("totp-accept-sha1"));

    // An answer with an error never repeats the secret.
    let taken = TotpCheck {
        taken_name: Some(EVIL.to_string()),
        ..Default::default()
    };
    let html = partial(None, EVIL, taken);
    assert!(!html.contains("<script"));
    assert!(!html.contains("otpauth"));
    assert!(element(&html, "new-totp-name").contains(r#"aria-invalid="true""#));
    assert!(element(&html, "totp-name-error").contains(r#"role="alert""#));

    let broken = TotpCheck {
        broken_app: true,
        ..Default::default()
    };
    let html = partial(None, "Pixel 8", broken);
    assert!(element(&html, "new-totp-check").contains(r#"aria-invalid="true""#));
    assert!(html.contains(r#"hx-vals='{"ignoreBrokenApp": true}'>Use SHA1 anyway"#));
}

#[test]
fn ssh_key_step_escapes_and_ties_errors() {
    let html = render(&AddSshPublicKeyPartial {
        key_title: Some(EVIL.to_string()),
        title_error: Some("title".to_string()),
        key_value: Some("</textarea><script>".to_string()),
        key_error: Some("key".to_string()),
    });
    assert!(!html.contains("<script"));
    assert_eq!(html.matches("</textarea>").count(), 1);
    for (id, error) in [
        ("key-title", "title-validation-feedback"),
        ("key-content", "key-validation-feedback"),
    ] {
        assert!(element(&html, id).contains(error));
        assert!(element(&html, error).contains(r#"role="alert""#));
    }
}

#[test]
fn passkey_step_has_its_states() {
    let html = render(&AddPasskeyPartial {
        challenge: "Y2hhbGxlbmdl".to_string(),
        class: PasskeyClass::Attested,
    });
    assert!(element(&html, "passkeyNamingForm").contains(r#"data-challenge="Y2hhbGxlbmdl""#));
    assert!(html.contains(r#"name="class" value="Attested""#));
    for state in ["ready", "waiting", "failed", "created"] {
        assert!(html.contains(&format!(r#"data-on="{state}""#)), "{state}");
    }
    assert!(element(&html, "passkeyNamingSubmitBtn").contains("hidden"));
}

#[test]
fn reset_code_form_works_without_scripts() {
    for wrong_code in [false, true] {
        let html = render(&ResetCredFormView {
            domain_info: domain_info(),
            wrong_code,
            ended: false,
        });
        assert!(html.contains(r#"<form action="/ui/reset" method="get">"#));
        let field = element(&html, "token");
        assert!(field.contains(r#"name="token""#));
        assert_eq!(field.contains(r#"aria-invalid="true""#), wrong_code);
        // One answer for a code that is wrong, used or expired.
        assert_eq!(
            html.contains("It may be wrong, already used or expired."),
            wrong_code
        );
        assert_eq!(html.matches("<h1").count(), 1);
        assert_eq!(html.matches("k-brand-name").count(), 1);
    }
}

/// The holder of the link learns that they need a new one, not why.
#[test]
fn reset_link_that_ended_asks_for_a_new_one() {
    let html = render(&ResetCredFormView {
        domain_info: domain_info(),
        wrong_code: true,
        ended: true,
    });
    assert!(html.contains("This link no longer works. Ask for a new one."));
    assert!(!html.contains("It may be wrong"));
    assert!(!html.contains("can take a few minutes"));
    assert!(element(&html, "token").contains(r#"aria-invalid="true""#));
    assert!(html.contains(r#"<form action="/ui/reset" method="get">"#));
}

#[test]
fn revoke_form_escapes_the_code() {
    let html = render(&RevokeCredFormView {
        domain_info: domain_info(),
        token: EVIL.to_string(),
    });
    assert!(!html.contains("<script>alert"));
    assert!(html.contains(r#"<form action="/ui/revoke" method="post">"#));
    assert!(html.contains(r#"type="hidden" name="token""#));
}

#[test]
fn ssh_key_step_starts_empty() {
    let html = render(&AddSshPublicKeyPartial {
        key_title: None,
        title_error: None,
        key_value: None,
        key_error: None,
    });
    assert!(!html.contains("role=\"alert\""));
    assert!(element(&html, "key-title").contains("autofocus"));
}
