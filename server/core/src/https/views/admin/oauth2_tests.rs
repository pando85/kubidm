use super::*;
use crate::https::views::admin::example::{
    assert_read_only, navbar, read_only_navbar, record, reference, EVIL,
};
use kubidmd_lib::server::directory::{oauth2::OAuth2ClientSettings, DirectoryRights};

fn group_scopes(name: &str) -> OAuth2GroupScopes {
    OAuth2GroupScopes {
        group: reference(DirectoryKind::Groups, 9, name),
        scopes: BTreeSet::from(["email".to_string(), "openid".to_string()]),
    }
}

/// A client that the reader can manage.
fn managed() -> (DirectoryRecord, OAuth2ClientDetail) {
    let mut record = DirectoryRecord {
        rights: DirectoryRights {
            name: true,
            delete: true,
            ..DirectoryRights::default()
        },
        ..record(7, "wiki")
    };
    record.row.displayname = Some("Team Wiki".to_string());
    let client = OAuth2ClientDetail {
        client_type: Some(OAuth2ClientType::Confidential),
        has_image: false,
        landing: Url::parse("https://wiki.example.com/").ok(),
        redirects: Some(BTreeSet::new()),
        scopes: Some(vec![group_scopes("editors")]),
        extra_scopes: Some(Vec::new()),
        claims: Some(Vec::new()),
        settings: OAuth2ClientSettings {
            requires_pkce: Some(true),
            asks_for_consent: Some(true),
            allows_localhost: None,
            short_username: Some(false),
            signature: Some(AsymmetricAlg::ES256),
            readable_access_tokens: Some(true),
            refresh_token_expiry: Some(57_600),
        },
        is_partial: false,
        read_secret: true,
        read_secret_now: true,
        delete_now: true,
    };
    (record, client)
}

fn html((record, client): (DirectoryRecord, OAuth2ClientDetail), privileged: bool) -> String {
    let origin = Url::parse("https://idm.example.com").expect("url");
    let page = ClientPage::new(record, client, privileged, &origin);
    ClientView {
        navbar_ctx: navbar(Page::Client(page.name().to_string())).say(|band| page.sentence(band)),
        page,
        neighbours: None,
        done: None,
        policies: Vec::new(),
        new_policy: None,
    }
    .render()
    .expect("render")
}

#[test]
fn what_a_manager_sees() {
    let page = html(managed(), true);
    assert!(page.contains("is open to <b>1 group</b>"));
    assert!(page
        .contains("https://idm.example.com/oauth2/openid/wiki/.well-known/openid-configuration"));
    assert!(page.contains("email, openid") && page.contains("16 hours"));
    assert!(page.contains("/secret\"") && page.contains("deleteModal"));
    assert!(!page.contains("href=\"/ui/unlock\"") && !page.contains("k-warn"));
    for absent in [
        "Extra scopes",
        "Custom claims",
        "id=\"client-secret\"",
        "can't see everything",
    ] {
        assert!(!page.contains(absent), "{absent}");
    }
}

#[test]
fn locked_and_partly_allowed() {
    let page = html(managed(), false);
    assert!(page.contains("To see the secret or delete this client"));
    assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));

    let (record, client) = managed();
    let only_secret = DirectoryRecord {
        rights: DirectoryRights::default(),
        ..record
    };
    let page = html((only_secret, client.clone()), true);
    assert!(page.contains("/secret\"") && !page.contains("deleteModal"));
    assert!(!page.contains("kubidm system oauth2"));

    let (record, client) = managed();
    let no_secret = OAuth2ClientDetail {
        read_secret: false,
        read_secret_now: false,
        ..client
    };
    let page = html((record, no_secret), true);
    assert!(!page.contains("/secret\"") && page.contains("deleteModal"));
}

/// An access profile can ask for a confirmation that is more recent than the unlocked time.
#[test]
fn confirmed_too_long_ago() {
    let old = |read_secret_now, delete_now| {
        let (record, client) = managed();
        let client = OAuth2ClientDetail {
            read_secret_now,
            delete_now,
            ..client
        };
        html((record, client), true)
    };
    let page = old(false, true);
    assert!(page.contains("To see the secret, first") && page.contains("href=\"/ui/unlock\""));
    assert!(!page.contains("/secret\"") && page.contains("deleteModal"));

    let page = old(true, false);
    assert!(page.contains("To delete this client, first"));
    assert!(page.contains("/secret\"") && !page.contains("deleteModal"));
}

#[test]
fn only_what_the_reader_can_read() {
    let (_, client) = managed();
    let client = OAuth2ClientDetail {
        landing: None,
        redirects: None,
        scopes: None,
        extra_scopes: None,
        claims: None,
        settings: OAuth2ClientSettings::default(),
        is_partial: true,
        read_secret: false,
        read_secret_now: false,
        delete_now: false,
        ..client
    };
    let page = html((record(7, "wiki"), client), true);
    assert!(page.contains("You can't see who can use it"));
    // Or a missing part would look like one that is empty.
    assert!(page.contains("can't see everything about this client"));
    for absent in [
        "Other redirect",
        "Sign-in settings",
        "hx-post",
        "/ui/unlock",
        "is open to",
    ] {
        assert!(!page.contains(absent), "{absent}");
    }
}

#[test]
fn nobody_can_use_it_yet() {
    let (record, mut client) = managed();
    client.scopes = Some(Vec::new());
    let page = html((record, client), true);
    assert!(page.contains("is open to <b>nobody yet</b>"));
    assert!(page.contains("update-scope-map wiki &lt;group&gt;"));
}

#[test]
fn weak_settings_are_marked() {
    let (record, mut client) = managed();
    client.settings.requires_pkce = Some(false);
    client.settings.signature = Some(AsymmetricAlg::RS256);
    assert_eq!(html((record, client), true).matches("k-warn").count(), 2);
}

#[test]
fn names_and_addresses_are_escaped() {
    let (mut record, mut client) = managed();
    record.row.displayname = Some(EVIL.to_string());
    record.row.description = Some(EVIL.to_string());
    client.landing = Url::parse("javascript:alert(1)").ok();
    client.redirects = Some(Url::parse("javascript:alert(2)").into_iter().collect());
    client.scopes = Some(vec![group_scopes(EVIL)]);
    client.extra_scopes = Some(vec![group_scopes(EVIL)]);
    client.claims = Some(vec![OAuth2GroupClaim {
        claim: EVIL.to_string(),
        group: reference(DirectoryKind::Groups, 9, EVIL),
        values: BTreeSet::from([EVIL.to_string()]),
        join: Default::default(),
    }]);
    let page = html((record, client), true);
    assert!(!page.contains("<script>alert"), "{page}");
    // Shown, and not a link.
    assert!(page.contains("javascript:alert(1)") && !page.contains("href=\"javascript"));

    let secret = SecretView {
        secret: EVIL.to_string(),
    };
    assert!(!secret.render().expect("render").contains("<script>alert"));
}

#[test]
fn durations() {
    for (seconds, words) in [
        (57_600, "16 hours"),
        (86_400, "1 day"),
        (5400, "90 minutes"),
        (61, "61 seconds"),
    ] {
        assert_eq!(duration_words(seconds), words);
    }
}

/// Another system signed them in, and the session can't be unlocked.
#[test]
fn a_session_that_can_only_read_has_no_way_to_unlock() {
    let (record, client) = managed();
    let origin = Url::parse("https://idm.example.com").expect("url");
    let page = ClientPage::new(record, client, false, &origin);
    assert!(page.locked_words().is_some());
    let view = ClientView {
        navbar_ctx: read_only_navbar(Page::Client("Team Wiki".to_string())),
        page,
        neighbours: None,
        done: None,
        policies: Vec::new(),
        new_policy: None,
    };
    assert_read_only(&view.render().expect("render"));
}
