use super::*;
use crate::https::views::admin::example::{
    assert_read_only, identity_provider, navbar, read_only_navbar, EVIL,
};

fn view(detail: DirectoryFederationDetail, privileged: bool, done: Option<Done>) -> ProviderView {
    let origin = Url::parse("https://id.example.org:8443").expect("url");
    let page = ProviderPage {
        detail,
        privileged,
        done,
        redirect_address: redirect_address(&origin),
    };
    ProviderView {
        navbar_ctx: navbar(Page::Provider(page.name().to_string())).say(|band| page.sentence(band)),
        page,
    }
}

fn html(detail: DirectoryFederationDetail) -> String {
    view(detail, true, None).render().expect("render")
}

fn list_html(providers: &[DirectoryFederation], may_create: bool, query: &str) -> String {
    ProvidersView {
        navbar_ctx: navbar(Page::Providers).say(|band| list_sentence(band, providers)),
        rows: providers
            .iter()
            .filter(|provider| matches(provider, query))
            .map(Row::new)
            .collect(),
        query: query.to_string(),
        may_create,
        may_see_more_unlocked: false,
        done: None,
    }
    .render()
    .expect("render")
}

#[test]
fn a_provider_shows_all_but_its_secret() {
    let page = html(identity_provider(3));
    for words in [
        "3 people sign in",
        "Sign in with Example",
        "For the people of Example",
        "kubidm-at-example",
        "https://idp.example.com/authorize",
        "https://idp.example.com/token",
        "https://idp.example.com/keys",
        "https://id.example.org:8443/ui/login/oauth2_landing",
        "Nobody can read it here",
    ] {
        assert!(page.contains(words), "{words}");
    }
    // It is not set.
    assert!(!page.contains("Introspection endpoint"));

    let mut quiet = identity_provider(1);
    quiet.shown.settings.display_name = None;
    let page = html(quiet);
    assert!(page.contains("1 person signs in") && page.contains("No button"));
    assert!(!page.contains("Sign in with"));
}

#[test]
fn a_provider_with_people_cannot_be_deleted() {
    let page = html(identity_provider(0));
    assert!(page.contains("Nobody signs in through"));
    assert!(page.contains("Nobody is linked to it, so nobody loses a way to sign in."));
    assert!(page.contains(
        r#"hx-post="/ui/api/admin/provider/00000000-0000-0000-0000-000000003a61/delete""#
    ));
    // The question and the new secret each have what the reader saw.
    assert_eq!(page.matches(r#"name="seen" value="5ee6""#).count(), 2);

    for (linked, words) in [
        (1, "1 person signs in through it. The server only deletes it after their link is taken away, on their page."),
        (4, "4 people sign in through it. The server only deletes it after their links are taken away, each on the page of the person."),
    ] {
        let page = html(identity_provider(linked));
        assert!(page.contains(words), "{page}");
        assert!(page.contains(r#"id="deleteModal""#));
        assert!(!page.contains("/delete\""));
    }
}

#[test]
fn only_who_may_change_it_gets_the_buttons() {
    let page = view(identity_provider(0), false, None)
        .render()
        .expect("render");
    assert!(page.contains("/ui/unlock") && !page.contains("hx-post"));
    assert!(!page.contains(r#"id="provider-change""#));

    let mut stranger = identity_provider(0);
    for right in [
        &mut stranger.may_change,
        &mut stranger.change_now,
        &mut stranger.may_replace_secret,
        &mut stranger.replace_secret_now,
        &mut stranger.may_delete,
        &mut stranger.delete_now,
    ] {
        *right = false;
    }
    let page = html(stranger);
    assert!(page.contains("Your account has no right to change this identity provider."));
    assert!(!page.contains("/ui/unlock") && !page.contains("hx-post"));

    let locked = ProviderView {
        navbar_ctx: read_only_navbar(Page::Provider("example_idp".to_string())),
        ..view(identity_provider(0), false, None)
    };
    assert_read_only(&locked.render().expect("render"));
}

#[test]
fn what_was_done_is_said_on_the_page() {
    for (done, words) in [
        (Done::Added, "The identity provider was added."),
        (Done::Saved, "Saved."),
    ] {
        let page = view(identity_provider(0), true, Some(done));
        assert!(page.render().expect("render").contains(words), "{words}");
    }
}

#[test]
fn the_list_says_who_has_a_button() {
    let first = identity_provider(3).shown;
    let second = DirectoryFederation {
        uuid: Uuid::from_u128(0x62),
        settings: FederationSettings {
            name: "partner".to_string(),
            authorisation_endpoint: Url::parse("https://login.partner.test/start").ok(),
            ..FederationSettings::default()
        },
        linked: 0,
    };
    let all = [first, second];
    let page = list_html(&all, true, "");
    assert!(page.contains("<b>2 identity providers</b>"));
    assert!(page.contains("3 people are linked to one."));
    assert!(page.contains("idp.example.com") && page.contains("login.partner.test"));
    assert!(page.contains("Sign in with Example") && page.contains("Nobody yet"));
    assert!(page.contains("/ui/admin/provider/new"));

    for (query, found) in [
        ("PARTNER", 1),
        ("people of", 1),
        ("idp.example", 1),
        ("", 2),
        ("mail", 0),
    ] {
        let page = list_html(&all, false, query);
        assert_eq!(page.matches(r#"class="k-cover""#).count(), found, "{query}");
        assert!(!page.contains("/ui/admin/provider/new"));
    }
    assert!(list_html(&all, false, "mail").contains("No identity provider matches"));
    assert!(list_html(&[], false, "").contains("no right to read them"));
    assert!(list_html(&[], true, "").contains("Everyone signs in with the credentials"));
}

#[test]
fn names_are_text_and_not_markup() {
    let mut detail = identity_provider(1);
    let settings = &mut detail.shown.settings;
    settings.name = EVIL.to_string();
    settings.display_name = Some(EVIL.to_string());
    settings.description = Some(EVIL.to_string());
    settings.client_id = EVIL.to_string();
    settings.scopes.insert(EVIL.to_string());
    assert!(!html(detail.clone()).contains("<script>alert"));
    assert!(!list_html(&[detail.shown], true, EVIL).contains("<script>alert"));
}

#[test]
fn a_missing_provider_does_not_say_whether_it_is_there() {
    let page = MissingView {
        navbar_ctx: navbar(Page::Providers),
        may_see_more_unlocked: false,
    };
    let page = page.render().expect("render");
    assert!(page.contains("It may have been deleted") && page.contains("no right to see it"));
}
