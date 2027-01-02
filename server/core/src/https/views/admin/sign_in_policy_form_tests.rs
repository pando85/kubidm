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
            "8-18",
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
