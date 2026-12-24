//! Kubidm: which cause the person is told when sign-in policies stop them.

use std::net::IpAddr;

use crypto_glue::{
    traits::DecodePem,
    x509::{x509_digest_public_key_sha256, Certificate},
};

use super::idm_tests::{request, session, setup_client_of_class, TEST_CURRENT_TIME};
use super::{ExplainedAuthorisation, SignInCause, SignInPolicy, SignInPolicyReason};
use crate::idm::accountpolicy::ResolvedAccountPolicy;
use crate::idm::oauth2::{AuthorisationRequestContext, AuthoriseResponse, Oauth2Error};
use crate::idm::server::IdmServerTransaction;
use crate::prelude::*;
use crate::value::{AuthType, CredentialType};

/// Thursday 1970-01-01 01:40 UTC.
const NOW: Duration = Duration::from_secs(TEST_CURRENT_TIME);

/// Every cause, from the one that the person can do least about.
const CAUSES: [SignInCause; 7] = [
    SignInCause::BrokenRules,
    SignInCause::AccountState,
    SignInCause::Time,
    SignInCause::Network,
    SignInCause::SessionPending,
    SignInCause::Credential(CredentialType::Mfa),
    SignInCause::AuthAge,
];

#[test]
fn the_cause_does_not_depend_on_the_order() {
    for (at, first) in CAUSES.into_iter().enumerate() {
        for second in CAUSES.into_iter().skip(at) {
            assert_eq!(first.or(second), first);
            assert_eq!(second.or(first), first);
        }
    }
    // The stronger credential meets both requirements.
    let mfa = SignInCause::Credential(CredentialType::Mfa);
    let passkey = SignInCause::Credential(CredentialType::Passkey);
    assert_eq!(mfa.or(passkey), passkey);
    assert_eq!(passkey.or(mfa), passkey);
}

#[test]
fn the_cause_of_one_policy() {
    let policy = SignInPolicy {
        uuid: Uuid::new_v4(),
        name: "test".to_string(),
        groups: None,
        minimum: Some(CredentialType::Passkey),
        max_auth_age: None,
        source_cidrs: Vec::new(),
        time_windows: Vec::new(),
        report_only: false,
        invalid: false,
    };
    let of = |reasons: &[SignInPolicyReason]| SignInCause::of(&policy, reasons);

    assert_eq!(of(&[]), None);
    for (reason, cause) in [
        (SignInPolicyReason::InvalidPolicy, SignInCause::BrokenRules),
        (SignInPolicyReason::AccountState, SignInCause::AccountState),
        (
            SignInPolicyReason::CredentialTypeMinimum,
            SignInCause::Credential(CredentialType::Passkey),
        ),
        (SignInPolicyReason::MaxAuthAge, SignInCause::AuthAge),
        (SignInPolicyReason::SourceCidr, SignInCause::Network),
        (SignInPolicyReason::TimeWindow, SignInCause::Time),
    ] {
        assert_eq!(of(&[reason]), Some(cause));
    }
    assert_eq!(
        of(&[
            SignInPolicyReason::CredentialTypeMinimum,
            SignInPolicyReason::MaxAuthAge,
            SignInPolicyReason::SourceCidr,
            SignInPolicyReason::TimeWindow,
        ]),
        Some(SignInCause::Time)
    );
}

async fn create_policy(idms: &IdmServer, client: Uuid, name: &str, attr: Attribute, value: Value) {
    let mut entry: EntryInitNew = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::SignInPolicy.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::SignInPolicyClient, Value::ReferN(client))
    );
    entry.add_ava(attr, value);
    let mut idms_prox_write = idms.proxy_write(NOW).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_create(vec![entry])
        .expect("create");
    idms_prox_write.commit().expect("commit");
}

/// From now on the policy only reports.
async fn only_report(idms: &IdmServer, name: &str) {
    let mut idms_prox_write = idms.proxy_write(NOW).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_modify(
            &filter!(f_eq(Attribute::Name, PartialValue::new_iname(name))),
            &ModifyList::new_list(vec![Modify::Present(
                Attribute::SignInPolicyReportOnly,
                Value::new_bool(true),
            )]),
        )
        .expect("modify");
    idms_prox_write.commit().expect("commit");
}

/// The answer for `ident`, who asks for `scope`.
async fn explain(
    idms: &IdmServer,
    ident: Option<&Identity>,
    acr_values: Option<&str>,
    scope: Option<&str>,
    resumed: bool,
) -> ExplainedAuthorisation {
    let mut auth_req = request(acr_values);
    auth_req.scope.extend(scope.map(str::to_string));
    let ctx = if resumed {
        AuthorisationRequestContext::resumed_session()
    } else {
        AuthorisationRequestContext::default()
    };
    let mut idms_prox_read = idms.proxy_read().await.expect("read txn");
    idms_prox_read.kubidm_explain_oauth2_authorisation(ident, &auth_req, &ctx, NOW)
}

fn assert_denied(explained: &ExplainedAuthorisation, cause: Option<SignInCause>) {
    assert!(matches!(explained.answer, Err(Oauth2Error::AccessDenied)));
    assert_eq!(explained.cause, cause);
}

#[idm_test]
async fn test_sign_in_cause_of_several_policies(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = setup_client_of_class(idms, NOW, EntryClass::OAuth2ResourceServerBasic).await;
    let outside: IpAddr = "192.0.2.1".parse().expect("ip");
    let person = session(idms, NOW, NOW, AuthType::Password, Source::Https(outside)).await;
    for (name, attr, value) in [
        (
            "strong",
            Attribute::SignInPolicyCredentialTypeMinimum,
            CredentialType::Passkey.into(),
        ),
        (
            "strong_enough",
            Attribute::SignInPolicyCredentialTypeMinimum,
            CredentialType::Mfa.into(),
        ),
        (
            "office",
            Attribute::SignInPolicySourceCidr,
            Value::new_iutf8n("10.0.0.0/8"),
        ),
        (
            "hours",
            Attribute::SignInPolicyTimeWindow,
            Value::new_iutf8n("fri 08:00-18:00"),
        ),
    ] {
        create_policy(idms, client, name, attr, value).await;
    }
    let passkey = SignInCause::Credential(CredentialType::Passkey);

    // All of them stop the person. A policy that only reports is never the cause.
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert_denied(&explained, Some(SignInCause::Time));
    only_report(idms, "hours").await;
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert_denied(&explained, Some(SignInCause::Network));

    only_report(idms, "office").await;
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert!(matches!(
        explained.answer,
        Ok(AuthoriseResponse::AuthenticationRequired { .. })
    ));
    assert_eq!(explained.cause, Some(passkey));
    let explained = explain(idms, Some(&person), None, None, true).await;
    assert_denied(&explained, Some(passkey));

    // What the client asks for counts as well.
    only_report(idms, "strong").await;
    let explained = explain(idms, Some(&person), None, None, true).await;
    assert_denied(
        &explained,
        Some(SignInCause::Credential(CredentialType::Mfa)),
    );
    let acr_values = Some("urn:kubidm:acr:passkey");
    let explained = explain(idms, Some(&person), acr_values, None, true).await;
    assert_denied(&explained, Some(passkey));

    only_report(idms, "strong_enough").await;
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert!(matches!(
        explained.answer,
        Ok(AuthoriseResponse::ConsentRequested { .. })
    ));
    assert_eq!(explained.cause, None);
}

/// The policies are not the cause of what is decided before them.
#[idm_test]
async fn test_sign_in_cause_is_only_for_policies(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = setup_client_of_class(idms, NOW, EntryClass::OAuth2ResourceServerBasic).await;
    let person = session(idms, NOW, NOW, AuthType::Password, Source::Internal).await;
    create_policy(
        idms,
        client,
        "hours",
        Attribute::SignInPolicyTimeWindow,
        Value::new_iutf8n("fri 08:00-18:00"),
    )
    .await;

    let explained = explain(idms, Some(&person), None, None, false).await;
    assert_denied(&explained, Some(SignInCause::Time));

    // A scope that the person does not have.
    let explained = explain(idms, Some(&person), None, Some("email"), false).await;
    assert_denied(&explained, None);

    // Nobody is signed in.
    let explained = explain(idms, None, None, None, false).await;
    assert!(matches!(
        explained.answer,
        Ok(AuthoriseResponse::AuthenticationRequired { .. })
    ));
    assert_eq!(explained.cause, None);
}

/// The server records a session a moment after the sign-in.
#[idm_test]
async fn test_sign_in_cause_of_a_session_not_recorded_yet(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = setup_client_of_class(idms, NOW, EntryClass::OAuth2ResourceServerBasic).await;
    create_policy(
        idms,
        client,
        "strong",
        Attribute::SignInPolicyCredentialTypeMinimum,
        CredentialType::Passkey.into(),
    )
    .await;

    let mut idms_prox_write = idms.proxy_write(NOW).await.expect("write txn");
    let uat = idms_prox_write
        .target_to_account(UUID_TESTPERSON_1)
        .expect("account")
        .to_userauthtoken(
            Uuid::new_v4(),
            SessionScope::PrivilegeCapable,
            NOW,
            &ResolvedAccountPolicy::test_policy(),
        )
        .expect("uat");
    let person = idms_prox_write
        .process_uat_to_identity(&uat, NOW, Source::Internal)
        .expect("identity");
    drop(idms_prox_write);

    // It is still stopped, as its strength is not known. This is so for a request that does not
    // follow a sign-in as well.
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert!(matches!(
        explained.answer,
        Ok(AuthoriseResponse::AuthenticationRequired { .. })
    ));
    assert_eq!(explained.cause, Some(SignInCause::SessionPending));
    let explained = explain(idms, Some(&person), None, None, true).await;
    assert_denied(&explained, Some(SignInCause::SessionPending));
}

/// A client certificate has no session to wait for, now or later.
#[idm_test]
async fn test_sign_in_cause_of_a_client_certificate(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = setup_client_of_class(idms, NOW, EntryClass::OAuth2ResourceServerBasic).await;
    let certificate = Certificate::from_pem(TEST_X509_CERT_DATA).expect("certificate");
    let public_key_s256 = x509_digest_public_key_sha256(&certificate).expect("public key");

    let mut idms_prox_write = idms.proxy_write(NOW).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Refers, Value::Refer(UUID_TESTPERSON_1)),
            (
                Attribute::Certificate,
                Value::Certificate(Box::new(certificate.clone()))
            )
        )])
        .expect("create");
    idms_prox_write.commit().expect("commit");

    let client_auth_info = ClientAuthInfo::from(ClientCertInfo {
        public_key_s256,
        certificate,
    });
    let mut idms_prox_read = idms.proxy_read().await.expect("read txn");
    let person = idms_prox_read
        .validate_client_auth_info_to_ident(client_auth_info, NOW)
        .expect("identity");
    drop(idms_prox_read);

    // The same decision and cause for a policy and for what the client asks for.
    let passkey = Some(SignInCause::Credential(CredentialType::Passkey));
    let acr_values = Some("urn:kubidm:acr:passkey");
    let explained = explain(idms, Some(&person), acr_values, None, true).await;
    assert_denied(&explained, passkey);

    create_policy(
        idms,
        client,
        "strong",
        Attribute::SignInPolicyCredentialTypeMinimum,
        CredentialType::Passkey.into(),
    )
    .await;
    let explained = explain(idms, Some(&person), None, None, false).await;
    assert!(matches!(
        explained.answer,
        Ok(AuthoriseResponse::AuthenticationRequired { .. })
    ));
    assert_eq!(explained.cause, passkey);
    let explained = explain(idms, Some(&person), None, None, true).await;
    assert_denied(&explained, passkey);
}
