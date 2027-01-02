use super::*;
use crate::https::views::admin::example::{
    assert_read_only, navbar, read_only_navbar, reference, EVIL,
};
use kubidm_proto::{attribute::Attribute, internal::Filter};
use kubidmd_lib::server::directory::{rules::DirectoryRule, DirectoryKind};
use std::collections::{BTreeMap, BTreeSet};

fn delegation(template: DelegationTemplate) -> DirectoryDelegation {
    let group = DirectoryKind::Groups;
    DirectoryDelegation {
        uuid: Uuid::from_u128(1),
        name: "delegation_x".to_string(),
        template: Some(template),
        receivers: vec![reference(group, 2, "helpers")],
        scope: Some(reference(group, 3, "staff")),
        narrowed: None,
        granted_by: Some(reference(DirectoryKind::People, 4, "ines")),
        enabled: true,
        drift: Vec::new(),
    }
}

fn html(delegation: DirectoryDelegation, privileged: bool) -> String {
    let delegation = Delegation::from(delegation);
    DelegationView {
        navbar_ctx: navbar(Page::Delegations).say(|band| delegation.sentence(band)),
        delegation,
        privileged,
        done: None,
    }
    .render()
    .expect("render")
}

/// If this fails, a template gives other rights than before. Then the words of [`rights_of`] have to
/// change too.
#[test]
fn the_words_are_about_these_rights() {
    use Attribute as A;
    let shown = [A::Class, A::Name, A::Spn, A::Uuid];
    let validity = [A::AccountExpire, A::AccountValidFrom];
    let credentials = [A::PrimaryCredential, A::PassKeys, A::AttestedPasskeys];
    let person = [A::DisplayName, A::MemberOf, A::OAuth2Session];
    let set = |parts: &[&[A]]| -> BTreeSet<A> { parts.concat().into_iter().collect() };
    for (template, reads, changes, deletes) in [
        (
            DelegationTemplate::Helpdesk,
            set(&[
                &shown,
                &person,
                &validity,
                &credentials,
                &[A::AccountSoftlockExpire],
            ]),
            set(&[&validity, &credentials, &[A::AccountSoftlockExpire]]),
            false,
        ),
        (
            DelegationTemplate::UserAdmin,
            set(&[&shown, &person, &validity, &[A::LegalName, A::Mail]]),
            set(&[&validity, &[A::DisplayName, A::LegalName]]),
            true,
        ),
        (
            DelegationTemplate::GroupAdmin,
            set(&[
                &shown,
                &[
                    A::Description,
                    A::Mail,
                    A::Member,
                    A::DynMember,
                    A::MemberOf,
                    A::EntryManagedBy,
                ],
            ]),
            BTreeSet::new(),
            false,
        ),
    ] {
        let grant = template.grant();
        assert_eq!(BTreeSet::from_iter(grant.search_attrs), reads);
        assert_eq!(BTreeSet::from_iter(grant.modify_attrs), changes);
        assert_eq!(grant.delete, deletes);
    }
}

#[test]
fn the_page_says_who_what_and_until_when() {
    let page = html(delegation(DelegationTemplate::Helpdesk), true);
    for text in [
        "<b>reset credentials</b>",
        "can sign in as them",
        "Someone ends it",
        "A delegation has no end date",
        "/ui/api/admin/delegation/00000000-0000-0000-0000-000000000001/end",
        "Links for new credentials",
        "href=\"/ui/admin/group/00000000-0000-0000-0000-000000000003/view\"",
    ] {
        assert!(page.contains(text), "{text}");
    }
    assert!(!page.contains("delegation-drift") && !page.contains("Only if"));

    // Before confirming that it is them.
    let page = html(delegation(DelegationTemplate::Helpdesk), false);
    assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("/ui/api/admin/"));

    let page = html(delegation(DelegationTemplate::GroupAdmin), true);
    assert!(page.contains("It is not about the people in it"));
    assert!(!page.contains("Links for new credentials"));
}

#[test]
fn one_that_gives_nothing_says_why() {
    let ok = || delegation(DelegationTemplate::Helpdesk);
    for (changed, why) in [
        (
            DirectoryDelegation {
                scope: None,
                ..ok()
            },
            "the group that it was about is gone",
        ),
        (
            DirectoryDelegation {
                receivers: Vec::new(),
                ..ok()
            },
            "the group that had them is gone",
        ),
        (
            DirectoryDelegation {
                template: None,
                ..ok()
            },
            "know what it is for",
        ),
        (
            DirectoryDelegation {
                enabled: false,
                ..ok()
            },
            "switched off",
        ),
    ] {
        let page = html(changed.clone(), true);
        assert!(page.contains(why), "{why}");
        assert!(page.contains("<b>no rights</b>") && !page.contains("<b>reset credentials</b>"));
        // It can still be ended.
        assert!(page.contains("endModal"), "{why}");
        assert_eq!(
            Delegation::from(changed).attention(),
            Some("Gives no rights")
        );
    }
    let drifted = DirectoryDelegation {
        drift: vec![EVIL.to_string()],
        ..ok()
    };
    assert!(html(drifted.clone(), true).contains("delegation-drift"));
    assert_eq!(Delegation::from(drifted).attention(), Some("Needs a look"));
    assert_eq!(Delegation::from(ok()).attention(), None);
}

/// A group that is gone ends the rule of a dynamic group, but only one part of this filter.
#[test]
fn the_filter_in_words() {
    let gone = Uuid::from_u128(9).to_string();
    let memberof = Filter::Eq("memberof".to_string(), gone.clone());
    let narrowed = |filter: Filter| DirectoryDelegation {
        narrowed: Some(DirectoryRule {
            filter: Some(filter),
            names: BTreeMap::from([(gone.clone(), None)]),
            fault: None,
        }),
        ..delegation(DelegationTemplate::UserAdmin)
    };
    let page = html(narrowed(memberof.clone()), true);
    assert!(page.contains("Only if") && page.contains("nobody matches this part"));
    // Not only there: the title and the dialog don't say more than it gives.
    assert!(page.contains("</b> in part of <") && page.contains("in part of staff"));
    let row = html(delegation(DelegationTemplate::UserAdmin), true);
    assert!(!row.contains("part of"));
    let page = html(narrowed(Filter::AndNot(Box::new(memberof))), true);
    assert!(page.contains("this part excludes nobody"));
}

#[test]
fn names_are_escaped() {
    let group = DirectoryKind::Groups;
    let evil = || DirectoryDelegation {
        name: EVIL.to_string(),
        receivers: vec![reference(group, 2, EVIL), reference(group, 5, EVIL)],
        scope: Some(reference(group, 3, EVIL)),
        drift: vec![EVIL.to_string()],
        ..delegation(DelegationTemplate::Helpdesk)
    };
    let list = DelegationsView {
        navbar_ctx: navbar(Page::Delegations),
        delegations: vec![evil().into()],
        done: None,
    }
    .render()
    .expect("render");
    for page in [html(evil(), true), list] {
        assert!(!page.contains("<script>alert"));
        assert!(page.contains("&#60;script&#62;"));
        assert!(page.contains("and 1 other group"));
    }
}

#[test]
fn words_of_the_list() {
    for (delegations, words) in [
        (0, "<b>no delegations</b>"),
        (1, "<b>1 delegation</b> gives a group rights"),
        (2, "<b>2 delegations</b> give groups rights"),
    ] {
        let rows = (0..delegations).map(|_| delegation(DelegationTemplate::Helpdesk).into());
        let page = DelegationsView {
            navbar_ctx: navbar(Page::Delegations).say(|band| list_sentence(band, delegations)),
            delegations: rows.collect(),
            done: None,
        }
        .render()
        .expect("render");
        assert!(page.contains(words), "{words}");
        assert_eq!(page.contains("There are no delegations"), delegations == 0);
    }
}

/// Another system signed them in, and the session can't be unlocked.
#[test]
fn a_session_that_can_only_read_has_no_way_to_unlock() {
    let view = DelegationView {
        navbar_ctx: read_only_navbar(Page::Delegations),
        delegation: Delegation::from(delegation(DelegationTemplate::Helpdesk)),
        privileged: false,
        done: None,
    };
    assert_read_only(&view.render().expect("render"));
}
