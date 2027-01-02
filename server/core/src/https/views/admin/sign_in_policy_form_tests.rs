use super::*;
use crate::https::views::admin::example::{
    assert_read_only, navbar, now, read_only_navbar, sign_in_policy, texts, EVIL,
};

fn draft_html(draft: Draft) -> String {
    FormView { draft }.render().expect("render")
}

fn check_html(check: Check) -> String {
    CheckView { check }.render().expect("render")
}

/// What the form of the page gives back.
fn settings(form: &PolicyForm, detail: &DirectorySignInPolicyDetail) -> SignInPolicySettings {
    let entered = form.entered(Some(detail)).expect("valid");
    assert!(entered.clients.is_empty() && entered.groups.is_empty());
    entered.settings
}

/// The next step after a change in the form.
fn check(
    detail: &DirectorySignInPolicyDetail,
    change: impl FnOnce(&mut PolicyForm),
) -> Option<Check> {
    let mut form = PolicyForm::of(detail);
    change(&mut form);
    let after = settings(&form, detail);
    Check::new(detail, &after, form, now())
}

#[test]
fn a_form_that_is_sent_back_changes_nothing() {
    let mut detail = sign_in_policy(false);
    // The browser makes one line of it.
    detail.shown.settings.description = Some("Only from\nthe  office".to_string());
    let form = PolicyForm::of(&detail);
    assert_eq!(form.description, "Only from the office");
    assert_eq!(settings(&form, &detail), detail.shown.settings);
    assert!(check(&detail, |_| ()).is_none());

    // As the browser sends it, and written in another way.
    let same = check(&detail, |form| {
        form.name = " Wiki_from_the_office ".to_string();
        form.networks = "2001:DB8::/32\r\n\r\n 10.0.0.0/8 \r\n".to_string();
        form.max_age = "60".to_string();
        form.max_age_unit = Unit::Minutes;
    });
    assert!(same.is_none());

    // An empty policy has an empty form.
    detail.shown.settings = SignInPolicySettings {
        name: "empty".to_string(),
        ..SignInPolicySettings::default()
    };
    detail.shown.clients.clear();
    detail.shown.groups.clear();
    let form = PolicyForm::of(&detail);
    assert_eq!(settings(&form, &detail), detail.shown.settings);
}

#[test]
fn names_that_the_page_did_not_have_are_looked_up() {
    let detail = sign_in_policy(false);
    let form = PolicyForm {
        clients: "wiki\r\nChat".to_string(),
        groups: "sales@example.com".to_string(),
        ..PolicyForm::of(&detail)
    };
    let entered = form.entered(Some(&detail)).expect("valid");
    assert_eq!(entered.settings.clients, detail.shown.settings.clients);
    assert_eq!(entered.clients, texts(&["chat"]));
    assert!(entered.settings.groups.is_empty());
    assert_eq!(entered.groups, texts(&["sales@example.com"]));

    // A new policy has no names yet.
    let entered = form.entered(None).expect("valid");
    assert_eq!(entered.clients, texts(&["chat", "wiki"]));
}

#[test]
fn a_mistake_is_next_to_its_field() {
    let valid = PolicyForm {
        name: "wiki".to_string(),
        clients: "wiki".to_string(),
        ..PolicyForm::default()
    };
    assert!(valid.entered(None).is_ok());
    for (form, field, words) in [
        (
            PolicyForm {
                name: " ".to_string(),
                ..valid.clone()
            },
            Field::Name,
            "Enter a name.",
        ),
        (
            PolicyForm {
                clients: "\r\n".to_string(),
                ..valid.clone()
            },
            Field::Clients,
            "Enter at least one app.",
        ),
        (
            PolicyForm {
                max_age: "0".to_string(),
                ..valid.clone()
            },
            Field::MaxAge,
            "Nobody can ever meet 0.",
        ),
        (
            PolicyForm {
                networks: "10.0.0.0/8\n10.0.0.0/33".to_string(),
                ..valid.clone()
            },
            Field::Networks,
            "Invalid network '10.0.0.0/33'",
        ),
        (
            PolicyForm {
                windows: "8-18".to_string(),
                ..valid.clone()
            },
            Field::Windows,
            "Invalid time '8'",
        ),
    ] {
        let problem = form.entered(None).expect_err(words);
        assert_eq!(problem.field, field);
        assert!(problem.words.contains(words), "{}", problem.words);
        // What was entered stays.
        let page = draft_html(Draft {
            policy: None,
            form: form.clone(),
            problem: Some(problem),
        });
        assert_eq!(page.matches("k-err\"").count(), 1, "{page}");
        assert_eq!(page.matches("autofocus").count(), 1, "{page}");
        for line in form.networks.lines().chain(form.windows.lines()) {
            assert!(page.contains(line));
        }
    }
}

#[test]
fn what_the_server_refuses_is_next_to_its_field() {
    let form = PolicyForm {
        name: "wiki ".to_string(),
        ..PolicyForm::default()
    };
    let syntax = |attr: Attribute| {
        OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attr.to_string()))
    };
    for (err, field) in [
        (
            OperationError::AttributeUniqueness(vec![Attribute::Name]),
            Some(Field::Name),
        ),
        (syntax(Attribute::Name), Some(Field::Name)),
        (syntax(Attribute::Description), Some(Field::Description)),
        (syntax(Attribute::Mail), None),
        (OperationError::AccessDenied, None),
    ] {
        assert_eq!(Problem::of(&err, &form).map(|problem| problem.field), field);
    }
}

#[test]
fn each_change_is_stricter_or_looser() {
    let before = sign_in_policy(false).shown.settings;
    let other = Uuid::from_u128(0xff);
    let effect = |change: &dyn Fn(&mut SignInPolicySettings)| {
        let mut after = before.clone();
        change(&mut after);
        let there = effect_of(&before, &after);
        // The way back is the opposite.
        assert_eq!(
            effect_of(&after, &before),
            Effect {
                stricter: there.looser,
                looser: there.stricter
            }
        );
        (there.stricter, there.looser)
    };
    const NONE: (bool, bool) = (false, false);
    const STRICTER: (bool, bool) = (true, false);
    const LOOSER: (bool, bool) = (false, true);
    const BOTH: (bool, bool) = (true, true);

    assert_eq!(effect(&|_| ()), NONE);
    assert_eq!(effect(&|new| new.name = "other".to_string()), NONE);

    assert_eq!(effect(&|new| new.clients.extend([other])), STRICTER);
    assert_eq!(effect(&|new| new.clients = BTreeSet::from([other])), BOTH);
    assert_eq!(effect(&|new| new.clients.clear()), LOOSER);

    // Without a group it is for everyone.
    assert_eq!(effect(&|new| new.groups.clear()), STRICTER);
    assert_eq!(effect(&|new| new.groups.extend([other])), STRICTER);
    assert_eq!(effect(&|new| new.groups = BTreeSet::from([other])), BOTH);

    assert_eq!(effect(&|new| new.minimum = None), LOOSER);
    assert_eq!(
        effect(&|new| new.minimum = Some(CredentialType::AttestedPasskey)),
        STRICTER
    );
    assert_eq!(effect(&|new| new.max_auth_age = None), LOOSER);
    assert_eq!(effect(&|new| new.max_auth_age = Some(60)), STRICTER);

    // Without a network or a time, all of them are fine.
    assert_eq!(effect(&|new| new.networks.clear()), LOOSER);
    assert_eq!(
        effect(&|new| new.networks = texts(&["10.0.0.0/8"])),
        STRICTER
    );
    assert_eq!(
        effect(&|new| new.windows = texts(&["sat 08:00-18:00"])),
        BOTH
    );

    // Without an app, the rest makes no difference.
    let unused = SignInPolicySettings {
        clients: BTreeSet::new(),
        ..before.clone()
    };
    let stricter = SignInPolicySettings {
        max_auth_age: Some(1),
        ..unused.clone()
    };
    assert_eq!(effect_of(&unused, &stricter), Effect::default());

    // The same if it asks for nothing.
    let nothing = SignInPolicySettings {
        clients: before.clients.clone(),
        ..SignInPolicySettings::default()
    };
    let for_more = SignInPolicySettings {
        clients: BTreeSet::from([other]),
        groups: BTreeSet::from([other]),
        ..nothing.clone()
    };
    assert_eq!(effect_of(&nothing, &for_more), Effect::default());
    assert_eq!(effect_of(&nothing, &unused), Effect::default());
    assert_eq!(
        effect_of(&nothing, &before),
        Effect {
            stricter: true,
            looser: false
        }
    );
    assert_eq!(
        effect_of(&before, &nothing),
        Effect {
            stricter: false,
            looser: true
        }
    );

    // Now it refuses everyone that it is for.
    let broken = SignInPolicySettings {
        networks: texts(&["the office"]),
        ..before.clone()
    };
    assert_eq!(
        effect_of(&broken, &before),
        Effect {
            stricter: false,
            looser: true
        }
    );
}

/// What the server checks again for who is signed in already.
#[test]
fn who_is_signed_in_is_only_named_if_it_is_true() {
    const EVERY_APP: &str = "People who are signed in to these apps already";
    const PUBLIC_APPS: &str = "In apps that are public clients";
    let nothing = SignInPolicySettings {
        clients: BTreeSet::from([Uuid::from_u128(0xa1)]),
        ..SignInPolicySettings::default()
    };
    let asks = |change: &dyn Fn(&mut SignInPolicySettings)| {
        let mut after = nothing.clone();
        change(&mut after);
        after
    };
    let said =
        |before: &SignInPolicySettings, after: &SignInPolicySettings, expected: Option<&str>| {
            let words = signed_in_words(before, after);
            assert_eq!(words.is_some(), expected.is_some(), "{words:?}");
            assert!(words
                .unwrap_or_default()
                .starts_with(expected.unwrap_or_default()));
        };

    let age = asks(&|new| new.max_auth_age = Some(60));
    let network = asks(&|new| new.networks = texts(&["10.0.0.0/8"]));
    let time = asks(&|new| new.windows = texts(&["sat 08:00-18:00"]));
    let passkey = asks(&|new| new.minimum = Some(CredentialType::Passkey));
    let all = asks(&|new| {
        new.max_auth_age = Some(60);
        new.networks = texts(&["10.0.0.0/8"]);
        new.windows = texts(&["sat 08:00-18:00"]);
    });
    // Like a policy that only reported before.
    for before in [&nothing, &SignInPolicySettings::default()] {
        said(before, &age, None);
        said(before, &network, Some(PUBLIC_APPS));
        said(before, &time, Some(EVERY_APP));
        said(before, &passkey, Some(EVERY_APP));
        said(before, &all, Some(EVERY_APP));
    }
    // Only what changes counts.
    said(&time, &all, Some(PUBLIC_APPS));
    said(&network, &all, Some(EVERY_APP));
    said(&all, &time, None);

    // A value that the server can't read refuses them too, but it never looks at the age.
    let broken = asks(&|new| new.networks = texts(&["the office"]));
    said(&nothing, &broken, Some(EVERY_APP));
    let never = asks(&|new| new.max_auth_age = Some(0));
    said(&nothing, &never, None);
}

#[test]
fn a_list_has_a_limit() {
    let lines = |count: usize| -> String {
        (0..count)
            .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
            .collect::<Vec<_>>()
            .join("\r\n")
    };
    let filled = |field: Field, text: String| {
        let mut form = PolicyForm {
            name: "wiki".to_string(),
            clients: "wiki".to_string(),
            ..PolicyForm::default()
        };
        match field {
            Field::Clients => form.clients = text,
            Field::Groups => form.groups = text,
            Field::Networks => form.networks = text,
            Field::Windows => form.windows = text,
            other => panic!("{other:?}"),
        }
        form
    };
    for field in [
        Field::Clients,
        Field::Groups,
        Field::Networks,
        Field::Windows,
    ] {
        let form = filled(field, lines(MOST_LINES + 1));
        assert_eq!(
            form.entered(None),
            Err(Problem::new(field, "Enter at most 100 lines."))
        );
    }
    assert!(filled(Field::Networks, lines(MOST_LINES))
        .entered(None)
        .is_ok());

    // What the policy has already can stay.
    let mut detail = sign_in_policy(false);
    detail.shown.settings.networks = entries(&lines(MOST_LINES + 5));
    let form = PolicyForm::of(&detail);
    assert_eq!(settings(&form, &detail), detail.shown.settings);
    let more = PolicyForm {
        networks: lines(MOST_LINES + 6),
        ..form
    };
    assert_eq!(
        more.entered(Some(&detail)),
        Err(Problem::new(Field::Networks, "Enter at most 105 lines."))
    );
}

#[test]
fn the_effect_is_shown_before_saving() {
    let detail = sign_in_policy(false);
    let stricter = check(&detail, |form| form.groups = String::new()).expect("a change");
    let page = check_html(stricter);
    assert!(page.contains("The policy refuses more sign-ins than now."));
    assert!(page.contains("This is for everyone, and for you too."));
    assert!(page.contains("<b>Everyone</b>") && page.contains("Now: team"));
    assert!(page.contains("within about 15 minutes"));
    // Only what changes.
    assert_eq!(page.matches("Now: ").count(), 1);
    assert!(page.contains(r#"name="step" value="save""#));
    assert!(page.contains(r#"name="seen" value="5ee4""#));

    let looser = check(&detail, |form| form.minimum = Minimum::None).expect("a change");
    let page = check_html(looser);
    assert!(page.contains("The policy refuses fewer sign-ins than now."));
    assert!(!page.contains(r#"id="check-warnings""#));

    // The server doesn't look at the age again, so nobody loses a session.
    let age = check(&detail, |form| {
        form.max_age = "1".to_string();
        form.max_age_unit = Unit::Minutes;
    })
    .expect("a change");
    let page = check_html(age);
    assert!(page.contains("The policy refuses more sign-ins than now."));
    assert!(!page.contains("15 minutes"), "{page}");

    let nothing = check(&detail, |form| {
        *form = PolicyForm {
            name: form.name.clone(),
            clients: form.clients.clone(),
            ..PolicyForm::default()
        }
    })
    .expect("a change");
    let page = check_html(nothing);
    assert!(page.contains("The policy refuses fewer sign-ins than now."));
    assert!(page.contains("The policy asks for nothing, so it does nothing."));

    // Nobody is refused as long as it only reports.
    let page = check_html(
        check(&sign_in_policy(true), |form| form.groups = String::new()).expect("a change"),
    );
    assert!(page.contains("The policy only reports, so this refuses nobody."));
    assert!(!page.contains(r#"id="check-warnings""#));
}

#[test]
fn the_button_to_save_sends_all_of_the_form() {
    let detail = sign_in_policy(false);
    let check = check(&detail, |form| {
        form.name = "new".to_string();
        form.minimum = Minimum::AttestedPasskey;
        form.networks = "10.0.0.0/8\r\n192.0.2.0/24".to_string();
    })
    .expect("a change");
    let sent = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(check.values())
        .append_pair("step", "save")
        .finish();
    let back: PolicyForm = serde_urlencoded::from_str(&sent).expect("form");
    assert_eq!(
        back,
        PolicyForm {
            step: Step::Save,
            ..check.form
        }
    );
}

#[test]
fn a_new_policy_is_added_in_one_step() {
    let page = draft_html(Draft {
        policy: None,
        form: PolicyForm {
            clients: "wiki".to_string(),
            ..PolicyForm::default()
        },
        problem: None,
    });
    assert!(page.contains(r#"hx-post="/ui/api/admin/sign_in_policy/create""#));
    assert!(page.contains("Add sign-in policy") && !page.contains("Show what it does"));
    assert!(page.contains(">\nwiki</textarea>"));
    assert!(page.contains("If all these groups are deleted, the policy is for everyone."));

    let page = draft_html(Draft {
        policy: Some(Uuid::from_u128(0x51)),
        form: PolicyForm::of(&sign_in_policy(false)),
        problem: None,
    });
    assert!(page.contains("Show what it does") && !page.contains("Add sign-in policy"));
    assert!(page.contains(r#"value="passkey" selected"#));
}

fn page(navbar_ctx: NavbarCtx, is_allowed: bool, can_write: bool) -> String {
    FormPageView {
        navbar_ctx,
        title: "Change",
        policy: Some(("wiki".to_string(), path_of(&Uuid::from_u128(0x51)))),
        is_allowed,
        can_write,
        draft: Draft {
            policy: Some(Uuid::from_u128(0x51)),
            form: PolicyForm::default(),
            problem: None,
        },
    }
    .render()
    .expect("render")
}

#[test]
fn the_form_is_only_for_who_can_send_it() {
    let at = || Page::SignInPolicy("wiki".to_string());
    assert!(page(navbar(at()), true, true).contains("hx-post"));
    let locked = page(navbar(at()), true, false);
    assert!(locked.contains("/ui/unlock") && !locked.contains("hx-post"));
    let stranger = page(navbar(at()), false, true);
    assert!(stranger.contains("has no right to do this") && !stranger.contains("hx-post"));
    assert_read_only(&page(read_only_navbar(at()), true, false));
}

#[test]
fn what_was_entered_is_text_and_not_markup() {
    let form = PolicyForm {
        seen: EVIL.to_string(),
        name: EVIL.to_string(),
        description: EVIL.to_string(),
        clients: format!("</textarea>{EVIL}"),
        groups: EVIL.to_string(),
        max_age: EVIL.to_string(),
        networks: EVIL.to_string(),
        windows: EVIL.to_string(),
        ..PolicyForm::default()
    };
    let detail = sign_in_policy(false);
    let lines = changed_settings(&detail, &SignInPolicySettings::default(), &form);
    let check = Check {
        uuid: detail.shown.uuid,
        form: form.clone(),
        lines,
        effect: "",
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let draft = Draft {
        policy: None,
        form,
        problem: Some(Problem::new(Field::Groups, EVIL)),
    };
    let draft = draft_html(draft);
    assert_eq!(draft.matches("</textarea>").count(), 4);
    assert!(!draft.contains("<script>alert"));
    assert!(!check_html(check).contains("<script>alert"));
}
