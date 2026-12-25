//! Kubidm: the client's calls for the conditions of access rules (access control profiles).
//! What the conditions do is tested in `stepup_auth_test`.

use kubidm_client::{
    AccessRule, AccessRuleConditionError, AccessRuleConditions, AccessRuleError, AccessRuleState,
    ClientError, KubidmClient, StatusCode,
};
use kubidm_proto::internal::{Filter, Modify, ModifyList};
use kubidmd_testkit::{
    login_put_admin_idm_admins, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use time::{Duration, OffsetDateTime};

const RULE: &str = "idm_acp_group_read";

/// The current time. Allowed as the server under test runs on the wall clock.
#[allow(clippy::disallowed_methods)]
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

async fn as_access_control_admin(rsclient: &KubidmClient) {
    login_put_admin_idm_admins(rsclient).await;
    rsclient
        .idm_group_add_members("idm_access_control_admins", &[ADMIN_TEST_USER])
        .await
        .expect("Failed to add admin to idm_access_control_admins");
}

async fn get(rsclient: &KubidmClient, rule: &str) -> AccessRule {
    rsclient
        .idm_access_rule_get(rule)
        .await
        .expect("Failed to get the rule")
        .unwrap_or_else(|| panic!("{rule} not found"))
}

async fn set(
    rsclient: &KubidmClient,
    rule: &AccessRule,
    conditions: &AccessRuleConditions,
) -> Result<(), AccessRuleError> {
    rsclient
        .idm_access_rule_set_conditions(rule, conditions, now())
        .await
}

/// Conditions are read back as they were set, one by one and together, and removed again.
/// Nothing else of the rule changes.
#[kubidmd_testkit::test]
async fn test_access_rule_conditions_round_trip(rsclient: &KubidmClient) {
    as_access_control_admin(rsclient).await;

    let original = get(rsclient, RULE).await;
    assert!(original.enabled);
    assert!(original.conditions.is_empty());
    assert_eq!(original.state_at(now()), AccessRuleState::Applies);
    assert!(original
        .receiver_groups
        .iter()
        .any(|group| group.starts_with("idm_access_control_admins@")));
    assert!(original.target.is_some());
    assert!(original
        .grants
        .read
        .as_ref()
        .is_some_and(|attrs| attrs.iter().any(|attr| attr == "name")));
    // By uuid it is the same rule.
    assert_eq!(get(rsclient, &original.uuid.to_string()).await, original);

    // With nanoseconds and an offset, as `--from now` can send.
    let from = (now() - Duration::hours(1)).to_offset(time::macros::offset!(+05:30));
    let mut conditions = AccessRuleConditions::default();
    for change in [
        |conditions: &mut AccessRuleConditions, _| conditions.require_reauth = true,
        |conditions: &mut AccessRuleConditions, _| conditions.reauth_max_age = Some(3600),
        |conditions: &mut AccessRuleConditions, from| conditions.from = Some(from),
        |conditions: &mut AccessRuleConditions, from| {
            conditions.until = Some(from + Duration::hours(2))
        },
        // Each one is replaced or removed with the others in place.
        |conditions: &mut AccessRuleConditions, _| conditions.reauth_max_age = Some(1800),
        |conditions: &mut AccessRuleConditions, _| conditions.require_reauth = false,
        |conditions: &mut AccessRuleConditions, _| conditions.from = None,
        |conditions: &mut AccessRuleConditions, _| *conditions = Default::default(),
    ] {
        change(&mut conditions, from);
        let rule = get(rsclient, RULE).await;
        set(rsclient, &rule, &conditions)
            .await
            .expect("Failed to set the conditions");
        assert_eq!(
            get(rsclient, RULE).await,
            AccessRule {
                conditions: conditions.clone(),
                ..original.clone()
            }
        );
    }
}

/// A change that was prepared from an older state of the rule is not made: it would drop or
/// overwrite a condition that nobody has seen.
#[kubidmd_testkit::test]
async fn test_access_rule_conditions_changed_since_read(rsclient: &KubidmClient) {
    as_access_control_admin(rsclient).await;

    let with_max_age = |conditions: &AccessRuleConditions, age| AccessRuleConditions {
        reauth_max_age: Some(age),
        ..conditions.clone()
    };
    let until = AccessRuleConditions {
        until: Some(now() + Duration::hours(1)),
        ..Default::default()
    };
    let from = AccessRuleConditions {
        from: Some(now() - Duration::hours(1)),
        ..Default::default()
    };
    let reauth = AccessRuleConditions {
        require_reauth: true,
        ..Default::default()
    };
    // Someone else adds, replaces or removes a condition after `stale` was read.
    for theirs in [
        reauth,
        from,
        until.clone(),
        with_max_age(&Default::default(), 60),
        with_max_age(&until, 30),
        AccessRuleConditions::default(),
    ] {
        let stale = get(rsclient, RULE).await;
        set(rsclient, &stale, &theirs)
            .await
            .expect("Failed to set the conditions");
        let result = set(rsclient, &stale, &with_max_age(&stale.conditions, 900)).await;
        assert!(
            matches!(result, Err(AccessRuleError::Changed)),
            "{result:?}"
        );
        assert_eq!(get(rsclient, RULE).await.conditions, theirs);
    }

    // A stored false is no condition, and doesn't stop a change.
    rsclient
        .modify(
            Filter::Eq("name".to_string(), RULE.to_string()),
            ModifyList::new_list(vec![Modify::Present(
                "acp_require_reauth".to_string(),
                "false".to_string(),
            )]),
        )
        .await
        .expect("Failed to store false");
    let rule = get(rsclient, RULE).await;
    assert!(rule.conditions.is_empty());
    let conditions = AccessRuleConditions {
        require_reauth: true,
        ..Default::default()
    };
    set(rsclient, &rule, &conditions)
        .await
        .expect("Failed to replace false");
    assert_eq!(get(rsclient, RULE).await.conditions, conditions);
}

/// Conditions that would lock people out by mistake are refused before anything is sent.
#[kubidmd_testkit::test]
async fn test_access_rule_conditions_refused(rsclient: &KubidmClient) {
    as_access_control_admin(rsclient).await;

    let rule = get(rsclient, RULE).await;
    let reauth = AccessRuleConditions {
        require_reauth: true,
        ..Default::default()
    };
    let manage = get(rsclient, "idm_acp_acp_manage").await;
    assert!(manage.is_protected());
    for (rule, conditions, expected) in [
        (
            &rule,
            AccessRuleConditions {
                reauth_max_age: Some(0),
                ..Default::default()
            },
            AccessRuleConditionError::ZeroMaxAge,
        ),
        (
            &rule,
            AccessRuleConditions {
                until: Some(now() - Duration::minutes(1)),
                ..Default::default()
            },
            AccessRuleConditionError::AlreadyEnded,
        ),
        (&manage, reauth, AccessRuleConditionError::ProtectedRule),
    ] {
        let result = set(rsclient, rule, &conditions).await;
        assert!(
            matches!(&result, Err(AccessRuleError::Refused(reason)) if *reason == expected),
            "{result:?}"
        );
        assert_eq!(&get(rsclient, &rule.name).await, rule);
    }
}

/// The list has all rules with their conditions. Who is not an access control admin gets no
/// rule, and can't change one.
#[kubidmd_testkit::test]
async fn test_access_rule_list_and_rights(rsclient: &KubidmClient) {
    as_access_control_admin(rsclient).await;
    let conditions = AccessRuleConditions {
        require_reauth: true,
        ..Default::default()
    };
    let rule = get(rsclient, RULE).await;
    set(rsclient, &rule, &conditions)
        .await
        .expect("Failed to set the conditions");

    let rules = rsclient
        .idm_access_rule_list()
        .await
        .expect("Failed to list the rules");
    assert!(rules.iter().any(|rule| rule.name == "idm_acp_acp_manage"));
    assert!(rules.is_sorted_by(|a, b| a.name < b.name));
    let with_conditions: Vec<_> = rules
        .iter()
        .filter(|rule| !rule.conditions.is_empty())
        .map(|rule| (rule.name.as_str(), &rule.conditions))
        .collect();
    assert_eq!(with_conditions, vec![(RULE, &conditions)]);
    assert!(rsclient
        .idm_access_rule_get("no_such_rule")
        .await
        .expect("Failed to look for a rule")
        .is_none());

    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to create the person");
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to set the password");

    let person = rsclient.new_session().expect("Failed to create a session");
    person
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate");
    person
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to re-authenticate");
    assert!(person
        .idm_access_rule_get(RULE)
        .await
        .expect("Failed to look for the rule")
        .is_none());
    assert!(person
        .idm_access_rule_list()
        .await
        .expect("Failed to list the rules")
        .is_empty());
    let rule = get(rsclient, RULE).await;
    let result = set(&person, &rule, &AccessRuleConditions::default()).await;
    assert!(
        matches!(
            result,
            Err(AccessRuleError::Changed)
                | Err(AccessRuleError::Client(ClientError::Http(
                    StatusCode::FORBIDDEN,
                    _,
                    _
                )))
        ),
        "{result:?}"
    );
    assert_eq!(get(rsclient, RULE).await.conditions, conditions);
}
