use super::*;
use crate::https::views::admin::example::{navbar, now, reference, EVIL};
use kubidmd_lib::server::directory::DirectoryKind;
use time::Duration;

const ACTIONS: [&str; 4] = ["/trial\"", "/enable\"", "/disable\"", "/reconcile\""];

fn health(name: &str) -> ScimTargetHealth {
    ScimTargetHealth {
        uuid: Uuid::from_u128(0x2f33),
        name: name.to_string(),
        is_partly_hidden: false,
        enabled: Some(true),
        dry_run: false,
        last_success: Some(now() - Duration::minutes(1)),
        last_error: None,
        pending: Some(0),
        reconcile_interval: std::time::Duration::from_secs(3600),
    }
}

/// For somebody who may do everything, in an unlocked session.
fn managed(health: ScimTargetHealth) -> DirectoryScimTarget {
    DirectoryScimTarget {
        health,
        description: None,
        url: Url::parse("https://wiki.example.com/scim/v2").ok(),
        scope_groups: Some(vec![reference(DirectoryKind::Groups, 7, "wiki_accounts")]),
        groups: Some(Vec::new()),
        sends_scope_groups: Some(false),
        deletes: Some(false),
        has_token: Some(true),
        is_partial: false,
        may_switch: true,
        switch_now: true,
        may_reconcile: true,
        reconcile_now: true,
    }
}

fn is_off() -> ScimTargetHealth {
    ScimTargetHealth {
        enabled: Some(false),
        ..health("wiki")
    }
}

fn is_trial() -> ScimTargetHealth {
    ScimTargetHealth {
        dry_run: true,
        pending: Some(3),
        ..health("wiki")
    }
}

fn html_after(target: DirectoryScimTarget, privileged: bool, done: Option<Did>) -> String {
    let page = TargetPage::new(target, privileged, done, now());
    TargetView {
        navbar_ctx: navbar(Page::ScimTarget(page.name().to_string()))
            .say(|band| page.sentence(band)),
        page,
    }
    .render()
    .expect("render")
}

fn html(target: DirectoryScimTarget) -> String {
    html_after(target, true, None)
}

/// The actions that the page has.
fn actions(page: &str) -> Vec<&'static str> {
    ACTIONS
        .into_iter()
        .filter(|action| page.contains(action))
        .collect()
}

#[test]
fn every_state_has_its_words_and_actions() {
    let [trial, enable, disable, reconcile] = ACTIONS;
    let on = || health("wiki");
    for (health, sentence, expected) in [
        (is_off(), "is <b>switched off</b>", &[trial, enable][..]),
        (
            ScimTargetHealth {
                enabled: None,
                ..on()
            },
            "is <b>switched off</b>",
            &[trial, enable],
        ),
        (
            is_trial(),
            "is in a <b>trial</b>",
            &[enable, disable, reconcile],
        ),
        (
            ScimTargetHealth {
                last_error: Some("unable to connect".to_string()),
                ..is_trial()
            },
            "has a trial that <b>doesn",
            &[enable, disable, reconcile],
        ),
        (on(), "is <b>up to date</b>", &[disable, reconcile]),
        (
            ScimTargetHealth {
                pending: Some(1),
                ..on()
            },
            "is getting <b>1 change</b>",
            &[disable, reconcile],
        ),
        (
            ScimTargetHealth {
                last_error: Some("unable to connect".to_string()),
                ..on()
            },
            "get <b>changes</b>",
            &[disable, reconcile],
        ),
        (
            ScimTargetHealth {
                last_success: None,
                pending: None,
                ..on()
            },
            "may miss <b>changes</b>",
            &[disable, reconcile],
        ),
        (
            ScimTargetHealth {
                last_success: Some(now() - Duration::days(1)),
                ..on()
            },
            "may miss <b>changes</b>",
            &[disable, reconcile],
        ),
    ] {
        let page = html(managed(health));
        assert!(page.contains(sentence), "{sentence}");
        assert_eq!(actions(&page), expected, "{sentence}");
        assert!(!page.contains("href=\"/ui/unlock\""), "{sentence}");
    }
}

#[test]
fn the_page_says_what_is_sent_and_to_where() {
    let page = html(managed(health("wiki")));
    for text in [
        "href=\"/ui/admin/group/00000000-0000-0000-0000-000000000007/view\"",
        "Is deactivated there",
        "https://wiki.example.com/scim/v2",
        "nobody can read it",
        "1 hour",
        "Last good run",
        "1 minute ago",
        "kubidm system scim-target",
    ] {
        assert!(page.contains(text), "{text}");
    }
    for text in ["target-no-token", "target-todo", "A part is left out"] {
        assert!(!page.contains(text), "{text}");
    }

    let page = html(DirectoryScimTarget {
        deletes: Some(true),
        sends_scope_groups: Some(true),
        ..managed(health("wiki"))
    });
    assert!(page.contains("Is deleted there") && page.contains("The groups of the people above"));
}

#[test]
fn an_error_says_what_to_do() {
    let failing = || ScimTargetHealth {
        last_error: Some("HTTP 503: down".to_string()),
        pending: Some(4),
        ..health("wiki")
    };
    let page = html(managed(failing()));
    assert!(page.contains("id=\"target-todo\"") && page.contains("HTTP 503: down"));
    assert!(page.contains("4 changes") && page.contains("scim_target_failing.html"));
    // The page is the status, and has no link to itself.
    assert!(!page.contains("scim-target status") && !page.contains("Open this target"));

    // The reason is known.
    let page = html(DirectoryScimTarget {
        has_token: Some(false),
        ..managed(failing())
    });
    assert!(page.contains("id=\"target-no-token\"") && !page.contains("id=\"target-todo\""));
    assert!(page.contains("scim-target set-bearer-token wiki"));
}

#[test]
fn what_was_asked_for_shows_while_it_is_so() {
    for (health, done, words) in [
        (is_trial(), Did::Trial, "wiki gets nothing"),
        (health("wiki"), Did::Enabled, "wiki is switched on."),
        (is_off(), Did::Disabled, "What it already has stays there."),
        (
            health("wiki"),
            Did::Asked,
            "You asked for a full comparison",
        ),
    ] {
        let page = html_after(managed(health), true, Some(done));
        assert!(
            page.contains("role=\"status\"") && page.contains(words),
            "{words}"
        );
    }
    for (health, done) in [
        (is_off(), Did::Trial),
        (is_trial(), Did::Enabled),
        (health("wiki"), Did::Disabled),
        (is_off(), Did::Asked),
        (health("wiki"), Did::Unknown),
    ] {
        let page = html_after(managed(health), true, Some(done));
        assert!(!page.contains("role=\"status\""), "{done:?}");
    }
}

#[test]
fn switching_on_says_who_is_sent() {
    let page = html(managed(is_trial()));
    assert!(
        page.contains("The trial found 3 changes to send.")
            && page.contains("<li>wiki_accounts</li>")
    );
    let page = html(managed(is_off()));
    assert!(page.contains("start a trial instead") && !page.contains("The trial found"));

    for (deletes, words) in [
        (false, "are deactivated there"),
        (true, "are deleted there"),
    ] {
        let page = html(DirectoryScimTarget {
            scope_groups: Some(Vec::new()),
            deletes: Some(deletes),
            ..managed(is_off())
        });
        assert!(page.contains("so nobody is.") && page.contains(words));
        assert!(!page.contains("<li>wiki_accounts</li>"));
    }
}

#[test]
fn a_locked_page_has_no_actions_and_a_way_to_unlock() {
    for health in [is_off(), is_trial(), health("wiki")] {
        let locked = DirectoryScimTarget {
            switch_now: false,
            reconcile_now: false,
            ..managed(health.clone())
        };
        // Also if the session is unlocked, but an access profile asks for a recent confirmation.
        for privileged in [false, true] {
            let page = html_after(locked.clone(), privileged, None);
            assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));
        }
        // Without the right, unlocking is of no use.
        let page = html(DirectoryScimTarget {
            may_switch: false,
            may_reconcile: false,
            ..locked
        });
        assert!(!page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));
    }
}

#[test]
fn what_the_reader_cannot_see_is_said() {
    let hidden = DirectoryScimTarget {
        url: None,
        scope_groups: None,
        groups: None,
        sends_scope_groups: None,
        deletes: None,
        has_token: None,
        is_partial: true,
        ..managed(ScimTargetHealth {
            is_partly_hidden: true,
            enabled: None,
            last_success: None,
            pending: None,
            ..health("wiki")
        })
    };
    let page = html(hidden);
    assert!(page.contains("see everything about this target"));
    assert!(page.contains("is a <b>SCIM target</b>") && page.contains("be shown to you"));
    // It is not known what these would do.
    assert_eq!(actions(&page), Vec::<&str>::new());
    for guess in ["switched off", "Nobody", "None yet", "Not set", "1 hour"] {
        assert!(!page.contains(guess), "{guess}");
    }
}

#[test]
fn the_address_shows_no_secret() {
    for (address, shown, is_cut) in [
        (
            "https://wiki.example.com/scim/v2",
            "https://wiki.example.com/scim/v2",
            false,
        ),
        (
            "https://addr-user:pa55@wiki.example.com:8443/scim?key=k3y#fr4gment",
            "https://wiki.example.com:8443/scim",
            true,
        ),
        (
            "https://t0ken@wiki.example.com/",
            "https://wiki.example.com/",
            true,
        ),
    ] {
        let url = Url::parse(address).expect("url");
        assert_eq!(shown_address(&url), (shown.to_string(), is_cut));
        let page = html(DirectoryScimTarget {
            url: Some(url),
            ..managed(health("wiki"))
        });
        assert_eq!(page.contains("A part is left out"), is_cut);
        for secret in ["addr-user", "pa55", "k3y", "fr4gment", "t0ken"] {
            assert!(!page.contains(secret), "{secret}");
        }
    }
}

#[test]
fn text_of_others_is_escaped() {
    let evil = ScimTargetHealth {
        last_error: Some(EVIL.to_string()),
        ..health(EVIL)
    };
    let mut page = managed(evil.clone());
    page.description = Some(EVIL.to_string());
    page.scope_groups = Some(vec![reference(DirectoryKind::Groups, 7, EVIL)]);
    page.groups = page.scope_groups.clone();
    page.has_token = Some(false);
    for enabled in [true, false] {
        page.health.enabled = Some(enabled);
        assert!(!html(page.clone()).contains(EVIL));
    }

    let rows = vec![Row::new(&evil, now())];
    let list = TargetsView {
        navbar_ctx: navbar(Page::ScimTargets).say(|band| list_sentence(band, &rows)),
        rows,
        may_create: true,
    };
    assert!(!list.render().expect("render").contains(EVIL));
}

#[test]
fn the_list_has_the_states() {
    let list = |targets: &[ScimTargetHealth], may_create| {
        let rows: Vec<_> = targets
            .iter()
            .map(|target| Row::new(target, now()))
            .collect();
        TargetsView {
            navbar_ctx: navbar(Page::ScimTargets).say(|band| list_sentence(band, &rows)),
            rows,
            may_create,
        }
        .render()
        .expect("render")
    };
    let failing = ScimTargetHealth {
        last_error: Some("unable to connect".to_string()),
        ..health("payroll")
    };
    let page = list(&[health("wiki"), is_off(), is_trial(), failing], true);
    for text in [
        "<b>4 SCIM targets</b>",
        "One needs a look.",
        "Up to date",
        "Switched off",
        "Trial, sends nothing",
        "The last run failed",
        "</span>1 minute ago",
        "href=\"/ui/admin/scim_target/00000000-0000-0000-0000-000000002f33/view\"",
        "scim-target create",
    ] {
        assert!(page.contains(text), "{text}");
    }
    let page = list(&[], false);
    assert!(page.contains("<b>no SCIM targets</b>") && !page.contains("scim-target create"));
}
