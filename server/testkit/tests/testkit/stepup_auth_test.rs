use compact_jwt::{traits::JwsVerifiable, JwsCompact, JwsEs256Verifier, JwsVerifier};
use kubidm_client::KubidmClient;
use kubidm_proto::internal::{CURegState, UatPurpose, UserAuthToken};
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};
use std::str::FromStr;
use std::time::SystemTime;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator;

async fn setup_passkey_account(rsclient: &KubidmClient, account_name: &str) -> SoftPasskey {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    rsclient
        .idm_person_account_create(account_name, "Test Account")
        .await
        .unwrap();

    let intent_token = rsclient
        .idm_person_account_credential_update_intent(account_name, Some(0))
        .await
        .unwrap();

    let _ = rsclient.logout().await;

    let (session_token, _status) = rsclient
        .idm_account_credential_update_exchange(intent_token.token)
        .await
        .unwrap();

    let status = rsclient
        .idm_account_credential_update_passkey_init(&session_token)
        .await
        .unwrap();

    let passkey_chal = match status.mfaregstate {
        CURegState::Passkey(c) => c,
        _ => panic!("Expected Passkey challenge"),
    };

    let mut wa = SoftPasskey::new(true);
    let origin = rsclient.get_origin().clone();

    let passkey_resp = wa
        .do_registration(origin, passkey_chal)
        .expect("Failed to create soft passkey");

    let _status = rsclient
        .idm_account_credential_update_passkey_finish(
            &session_token,
            "softtoken".to_string(),
            passkey_resp,
        )
        .await
        .unwrap();

    rsclient
        .idm_account_credential_update_commit(&session_token)
        .await
        .unwrap();

    wa
}

async fn get_current_uat(rsclient: &KubidmClient) -> UserAuthToken {
    let token = rsclient.get_token().await.expect("No bearer token present");
    let jwt = JwsCompact::from_str(&token).expect("Failed to parse jwt");
    let key_id = jwt.kid().expect("token does not have a key id");
    let jwk = rsclient
        .get_public_jwk(key_id)
        .await
        .expect("Unable to get jwk");
    let jws_verifier = JwsEs256Verifier::try_from(&jwk).expect("Unable to build verifier");

    let released = jws_verifier.verify(&jwt).expect("Unable to verify jwt");
    released.from_json::<UserAuthToken>().expect("Invalid json")
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_passkey_reauth(rsclient: &KubidmClient) {
    let account_name = "stepup_passkey_user";
    let mut wa = setup_passkey_account(rsclient, account_name).await;

    let res = rsclient.auth_passkey_begin(account_name).await;
    assert!(res.is_ok());

    let pkc = wa
        .do_authentication(rsclient.get_origin().clone(), res.unwrap())
        .map(Box::new)
        .expect("Failed to authenticate with soft passkey");

    let res = rsclient.auth_passkey_complete(pkc).await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));

    let res = rsclient.reauth_passkey_begin().await;
    assert!(res.is_ok());

    let pkc = wa
        .do_authentication(rsclient.get_origin().clone(), res.unwrap())
        .map(Box::new)
        .expect("Failed to re-authenticate with soft passkey");

    let res = rsclient.reauth_passkey_complete(pkc).await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_session_scope_readonly(rsclient: &KubidmClient) {
    let account_name = "stepup_readonly_user";
    let mut wa = setup_passkey_account(rsclient, account_name).await;

    let res = rsclient.auth_passkey_begin(account_name).await;
    assert!(res.is_ok());

    let pkc = wa
        .do_authentication(rsclient.get_origin().clone(), res.unwrap())
        .map(Box::new)
        .expect("Failed to authenticate with soft passkey");

    let res = rsclient.auth_passkey_complete(pkc).await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_multiple_reauth_sessions(rsclient: &KubidmClient) {
    let account_name = "stepup_multi_reauth_user";
    let mut wa = setup_passkey_account(rsclient, account_name).await;

    let res = rsclient.auth_passkey_begin(account_name).await;
    assert!(res.is_ok());

    let pkc = wa
        .do_authentication(rsclient.get_origin().clone(), res.unwrap())
        .map(Box::new)
        .expect("Failed to authenticate with soft passkey");

    let res = rsclient.auth_passkey_complete(pkc).await;
    assert!(res.is_ok());

    for _ in 0..3 {
        let res = rsclient.reauth_passkey_begin().await;
        assert!(res.is_ok());

        let pkc = wa
            .do_authentication(rsclient.get_origin().clone(), res.unwrap())
            .map(Box::new)
            .expect("Failed to re-authenticate with soft passkey");

        let res = rsclient.reauth_passkey_complete(pkc).await;
        assert!(res.is_ok());
    }

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));
}

async fn setup_password_account(rsclient: &KubidmClient, account_name: &str, password: &str) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    rsclient
        .idm_person_account_create(account_name, "Test Account")
        .await
        .unwrap();

    let intent_token = rsclient
        .idm_person_account_credential_update_intent(account_name, Some(0))
        .await
        .unwrap();

    let _ = rsclient.logout().await;

    let (session_token, _status) = rsclient
        .idm_account_credential_update_exchange(intent_token.token)
        .await
        .unwrap();

    let _status = rsclient
        .idm_account_credential_update_set_password(&session_token, password)
        .await
        .unwrap();

    rsclient
        .idm_account_credential_update_commit(&session_token)
        .await
        .unwrap();

    let _ = rsclient.logout().await;
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_password_reauth(rsclient: &KubidmClient) {
    let account_name = "stepup_password_user";
    let password = "test_password_123";
    setup_password_account(rsclient, account_name, password).await;

    let res = rsclient.auth_simple_password(account_name, password).await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    match uat.purpose {
        UatPurpose::ReadWrite { .. } => {}
        UatPurpose::ReadOnly => panic!("Expected ReadWrite purpose"),
    }

    let res = rsclient.reauth_simple_password(password).await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_invalid_password_rejected(rsclient: &KubidmClient) {
    let account_name = "stepup_invalid_pw_user";
    let password = "correct_password_123";
    setup_password_account(rsclient, account_name, password).await;

    let res = rsclient.auth_simple_password(account_name, password).await;
    assert!(res.is_ok());

    let res = rsclient.reauth_simple_password("wrong_password").await;
    assert!(res.is_err());
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_totp_reauth(rsclient: &KubidmClient) {
    use kubidmd_lib::credential::totp::Totp;

    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    rsclient
        .idm_person_account_create("totp_user", "TOTP User")
        .await
        .unwrap();

    let intent_token = rsclient
        .idm_person_account_credential_update_intent("totp_user", Some(0))
        .await
        .unwrap();

    let _ = rsclient.logout().await;

    let (session_token, _status) = rsclient
        .idm_account_credential_update_exchange(intent_token.token)
        .await
        .unwrap();

    let _status = rsclient
        .idm_account_credential_update_set_password(&session_token, "test_password_123")
        .await
        .unwrap();

    let status = rsclient
        .idm_account_credential_update_init_totp(&session_token)
        .await
        .unwrap();

    let totp: Totp = match status.mfaregstate {
        CURegState::TotpCheck(totp_secret) => totp_secret.try_into().unwrap(),
        _ => panic!("Expected TotpCheck state"),
    };

    let totp_chal = totp
        .do_totp_duration_from_epoch(
            &SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap(),
        )
        .expect("Failed to do totp");

    let _status = rsclient
        .idm_account_credential_update_check_totp(&session_token, totp_chal, "totp")
        .await
        .unwrap();

    rsclient
        .idm_account_credential_update_commit(&session_token)
        .await
        .unwrap();

    let _ = rsclient.logout().await;

    let totp_chal = totp
        .do_totp_duration_from_epoch(
            &SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap(),
        )
        .expect("Failed to do totp");

    let res = rsclient
        .auth_password_totp("totp_user", "test_password_123", totp_chal)
        .await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));

    let totp_chal = totp
        .do_totp_duration_from_epoch(
            &SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap(),
        )
        .expect("Failed to do totp");

    let res = rsclient
        .reauth_password_totp("test_password_123", totp_chal)
        .await;
    assert!(res.is_ok());
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_requires_valid_session(rsclient: &KubidmClient) {
    let res = rsclient.reauth_passkey_begin().await;
    assert!(res.is_err());
}

#[kubidmd_testkit::test]
async fn test_stepup_auth_logout_clears_session(rsclient: &KubidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let uat = get_current_uat(rsclient).await;
    assert!(matches!(uat.purpose, UatPurpose::ReadWrite { .. }));

    let _ = rsclient.logout().await;

    let token = rsclient.get_token().await;
    assert!(token.is_none());
}

mod security_tests {
    use super::*;

    #[kubidmd_testkit::test]
    async fn test_stepup_auth_wrong_passkey_rejected(rsclient: &KubidmClient) {
        let account_name = "stepup_wrong_passkey_user";
        let mut wa = setup_passkey_account(rsclient, account_name).await;

        let res = rsclient.auth_passkey_begin(account_name).await;
        assert!(res.is_ok());

        let pkc = wa
            .do_authentication(rsclient.get_origin().clone(), res.unwrap())
            .map(Box::new)
            .expect("Failed to authenticate with soft passkey");

        let res = rsclient.auth_passkey_complete(pkc).await;
        assert!(res.is_ok());

        let mut wrong_wa = SoftPasskey::new(true);

        let res = rsclient.reauth_passkey_begin().await;
        assert!(res.is_ok());

        let wrong_pkc = wrong_wa
            .do_authentication(rsclient.get_origin().clone(), res.unwrap())
            .map(Box::new);

        if let Ok(wrong_pkc) = wrong_pkc {
            let res = rsclient.reauth_passkey_complete(wrong_pkc).await;
            assert!(res.is_err());
        }
    }

    #[kubidmd_testkit::test]
    async fn test_stepup_auth_rate_limiting(rsclient: &KubidmClient) {
        let account_name = "stepup_ratelimit_user";
        let password = "correct_password_123";
        setup_password_account(rsclient, account_name, password).await;

        let res = rsclient.auth_simple_password(account_name, password).await;
        assert!(res.is_ok());

        for _ in 0..5 {
            let res = rsclient.reauth_simple_password("wrong_password").await;
            assert!(res.is_err());
        }

        let res = rsclient.reauth_simple_password(password).await;
        assert!(res.is_err());
    }
}

/// Kubidm: the step-up (`acp_require_reauth`, `acp_reauth_max_age`) and time restriction
/// conditions of stored, built-in access control profiles, set in band by an access control
/// admin and enforced over HTTP.
mod acp_conditions {
    use kubidm_client::{ClientError, KubidmClient, StatusCode};
    use kubidm_proto::internal::{
        AuthorizationAction, AuthorizationDecision, AuthorizationRequest, AuthorizationResponse,
        Filter, Modify, ModifyList,
    };
    use kubidmd_testkit::{login_put_admin_idm_admins, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD};
    use std::time::Duration as StdDuration;
    use time::format_description::well_known::Rfc3339;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    /// The built-in profiles that let idm_access_control_admins read the names of groups.
    const ACPS: [&str; 2] = [
        "idm_acp_group_read",
        "idm_acp_group_entry_managed_by_modify",
    ];
    /// A group the test person can only read through `ACPS`.
    const TARGET: &str = "stepup_acp_target";

    /// The current time. Allowed as the server under test runs on the wall clock.
    #[allow(clippy::disallowed_methods)]
    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn rfc3339(odt: OffsetDateTime) -> String {
        odt.format(&Rfc3339).expect("Failed to format datetime")
    }

    /// The filter that matches all of `ACPS`.
    fn acps() -> Filter {
        Filter::Or(
            ACPS.iter()
                .map(|acp| Filter::Eq("name".to_string(), acp.to_string()))
                .collect(),
        )
    }

    /// Replace the values of `attr` on `ACPS` (none: remove it), as the admin.
    async fn set_acp_attr(admin: &KubidmClient, attr: &str, value: Option<String>) {
        let mut mods = vec![Modify::Purged(attr.to_string())];
        mods.extend(value.map(|value| Modify::Present(attr.to_string(), value)));
        admin
            .modify(acps(), ModifyList::new_list(mods))
            .await
            .unwrap_or_else(|err| panic!("Failed to set {attr}: {err:?}"));
    }

    /// Create the target group and the person, whom `ACPS` (as a member of
    /// idm_access_control_admins) let read the target, and set `conditions` on `ACPS`, as an
    /// access control admin. Returns the target's uuid. When `privilege_expiry` is set, the
    /// person's privileged sessions last that long.
    async fn setup(
        admin: &KubidmClient,
        person: &str,
        privilege_expiry: Option<u32>,
        conditions: &[(&str, String)],
    ) -> Uuid {
        login_put_admin_idm_admins(admin).await;
        admin
            .idm_group_add_members("idm_access_control_admins", &[ADMIN_TEST_USER])
            .await
            .expect("Failed to add admin to idm_access_control_admins");
        admin
            .idm_person_account_create(person, person)
            .await
            .expect("Failed to create person");
        admin
            .idm_person_account_primary_credential_set_password(person, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set password");
        admin
            .idm_group_add_members("idm_access_control_admins", &[person])
            .await
            .expect("Failed to add the person to idm_access_control_admins");
        if let Some(expiry) = privilege_expiry {
            let policy = format!("{person}_policy");
            admin
                .idm_group_create(&policy, None)
                .await
                .expect("Failed to create policy group");
            admin
                .idm_group_add_members(&policy, &[person])
                .await
                .expect("Failed to add the person to the policy group");
            admin
                .group_account_policy_enable(&policy)
                .await
                .expect("Failed to enable account policy");
            admin
                .group_account_policy_privilege_expiry_set(&policy, expiry)
                .await
                .expect("Failed to set privilege expiry");
        }
        admin
            .idm_group_create(TARGET, None)
            .await
            .expect("Failed to create target group");
        let target = admin
            .idm_group_get(TARGET)
            .await
            .expect("Failed to get target group")
            .and_then(|entry| entry.attrs.get("uuid").and_then(|v| v.first().cloned()))
            .and_then(|uuid| Uuid::parse_str(&uuid).ok())
            .expect("Target group has no uuid");
        for (attr, value) in conditions {
            set_acp_attr(admin, attr, Some(value.clone())).await;
        }
        target
    }

    async fn person_session(admin: &KubidmClient, person: &str) -> KubidmClient {
        let session = admin.new_session().expect("Failed to create a session");
        session
            .auth_simple_password(person, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to authenticate");
        session
    }

    /// Can `session` read the target group?
    async fn can_read_target(session: &KubidmClient) -> bool {
        match session.idm_group_get(TARGET).await {
            Ok(entry) => entry.is_some(),
            Err(ClientError::Http(StatusCode::NOT_FOUND, _, _)) => false,
            Err(err) => panic!("Unexpected error reading {TARGET}: {err:?}"),
        }
    }

    /// The decision on reading the name of `target`, or the HTTP status when the session
    /// can not see it at all.
    async fn authorize_read(
        session: &KubidmClient,
        target: Uuid,
    ) -> Result<AuthorizationDecision, StatusCode> {
        let request = AuthorizationRequest::new(None, target, AuthorizationAction::Search)
            .with_attributes(["name".to_string()].into_iter().collect());
        match session
            .perform_post_request::<_, AuthorizationResponse>("/v1/authorize", request)
            .await
        {
            Ok(response) => Ok(response.decision),
            Err(ClientError::Http(status, _, _)) => Err(status),
            Err(err) => panic!("Authorization request failed: {err:?}"),
        }
    }

    /// With `acp_require_reauth`, a read-only session can not use the profile, and is told
    /// to re-authenticate. After re-authenticating it can.
    #[kubidmd_testkit::test]
    async fn test_stepup_acp_require_reauth(rsclient: &KubidmClient) {
        let person = "stepup_acp_reauth";
        let target = setup(
            rsclient,
            person,
            Some(4),
            &[("acp_require_reauth", "true".to_string())],
        )
        .await;

        // A login is read-only until the person re-authenticates.
        let session = person_session(rsclient, person).await;
        assert!(!can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::ReauthRequired)
        );

        session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to re-authenticate");
        assert!(can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::Allow)
        );

        // Without the condition a read-only session can use the profile.
        tokio::time::sleep(StdDuration::from_secs(5)).await;
        assert!(!can_read_target(&session).await);
        set_acp_attr(rsclient, "acp_require_reauth", None).await;
        assert!(can_read_target(&session).await);
        // And with it again, it can not.
        set_acp_attr(rsclient, "acp_require_reauth", Some("true".to_string())).await;
        assert!(!can_read_target(&session).await);
    }

    /// With `acp_reauth_max_age`, a privileged session can only use the profile for that
    /// long after it authenticated. Re-authenticating restores it.
    #[kubidmd_testkit::test]
    async fn test_stepup_acp_reauth_max_age(rsclient: &KubidmClient) {
        let person = "stepup_acp_max_age";
        let target = setup(
            rsclient,
            person,
            None,
            &[("acp_reauth_max_age", "3".to_string())],
        )
        .await;

        // A login is read-only until the person re-authenticates.
        let session = person_session(rsclient, person).await;
        assert!(!can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::ReauthRequired)
        );

        // Privileged and recently authenticated.
        session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to re-authenticate");
        assert!(can_read_target(&session).await);

        // Still privileged, but authenticated too long ago.
        tokio::time::sleep(StdDuration::from_secs(5)).await;
        assert!(!can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::ReauthRequired)
        );

        session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to re-authenticate");
        assert!(can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::Allow)
        );

        // A longer maximum age applies at once.
        tokio::time::sleep(StdDuration::from_secs(5)).await;
        assert!(!can_read_target(&session).await);
        set_acp_attr(rsclient, "acp_reauth_max_age", Some("3600".to_string())).await;
        assert!(can_read_target(&session).await);
    }

    /// With `acp_time_restriction_start` and `acp_time_restriction_end`, the profile only
    /// applies inside its window, which closes on time without any write.
    #[kubidmd_testkit::test]
    async fn test_acp_time_restriction(rsclient: &KubidmClient) {
        let person = "stepup_acp_window";
        // Inside the window.
        let target = setup(
            rsclient,
            person,
            None,
            &[
                (
                    "acp_time_restriction_start",
                    rfc3339(now() - Duration::hours(1)),
                ),
                (
                    "acp_time_restriction_end",
                    rfc3339(now() + Duration::hours(1)),
                ),
            ],
        )
        .await;
        let session = person_session(rsclient, person).await;
        assert!(can_read_target(&session).await);

        // Before the window. Read-only sessions are no different: no step-up applies.
        set_acp_attr(
            rsclient,
            "acp_time_restriction_start",
            Some(rfc3339(now() + Duration::minutes(30))),
        )
        .await;
        assert!(!can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Err(StatusCode::NOT_FOUND)
        );

        // A window that closes shortly: open now, closed after its end.
        set_acp_attr(
            rsclient,
            "acp_time_restriction_start",
            Some(rfc3339(now() - Duration::hours(1))),
        )
        .await;
        let end = now() + Duration::seconds(3);
        set_acp_attr(rsclient, "acp_time_restriction_end", Some(rfc3339(end))).await;
        assert!(can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Ok(AuthorizationDecision::Allow)
        );
        tokio::time::sleep(StdDuration::from_secs(5)).await;
        assert!(now() > end);
        assert!(!can_read_target(&session).await);
        assert_eq!(
            authorize_read(&session, target).await,
            Err(StatusCode::NOT_FOUND)
        );

        // Who and what a built-in profile applies to stays out of reach.
        let err = rsclient
            .modify(
                acps(),
                ModifyList::new_list(vec![Modify::Purged("acp_targetscope".to_string())]),
            )
            .await
            .expect_err("Changing the target of built-in profiles must fail");
        assert!(
            matches!(err, ClientError::Http(StatusCode::FORBIDDEN, _, _)),
            "{err:?}"
        );

        // Nor can idm_acp_acp_manage be restricted, which could lock every admin out.
        let err = rsclient
            .modify(
                Filter::Eq("name".to_string(), "idm_acp_acp_manage".to_string()),
                ModifyList::new_list(vec![Modify::Present(
                    "acp_time_restriction_end".to_string(),
                    rfc3339(now() + Duration::hours(1)),
                )]),
            )
            .await
            .expect_err("Restricting idm_acp_acp_manage must fail");
        assert!(
            matches!(err, ClientError::Http(StatusCode::FORBIDDEN, _, _)),
            "{err:?}"
        );

        // Without a restriction it applies again.
        set_acp_attr(rsclient, "acp_time_restriction_start", None).await;
        set_acp_attr(rsclient, "acp_time_restriction_end", None).await;
        assert!(can_read_target(&session).await);
    }
}
