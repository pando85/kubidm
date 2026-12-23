//! Kubidm: keep secrets out of the logs.
//!
//! Changes, entries and filters are written to the logs at debug and trace level. Their `Debug`
//! output names every attribute, but not the value of one that holds a secret, whatever the type
//! of the value.

use crate::prelude::*;
use std::{collections::BTreeMap, fmt};

/// Whether the values of this attribute are, or contain, a secret: a password (or its hash), a key,
/// or a code that gives access. The test below finds those that their syntax gives away.
fn holds_secrets(attr: &Attribute) -> bool {
    matches!(
        attr,
        // Plain strings, for their syntax.
        Attribute::OAuth2ClientSecret
            | Attribute::PasswordImport
            | Attribute::UnixPasswordImport
            // The rest.
            | Attribute::ApplicationPassword
            | Attribute::CredentialUpdateIntentToken
            | Attribute::DomainTokenKey
            | Attribute::Es256PrivateKeyDer
            | Attribute::FernetPrivateKeyStr
            | Attribute::IdVerificationEcKey
            | Attribute::JwsEs256PrivateKey
            | Attribute::KeyActionImportJwsEs256
            | Attribute::KeyActionImportJwsRs256
            | Attribute::KeyInternalData
            // Mails with the code of a reset link.
            | Attribute::MessageTemplate
            | Attribute::OAuth2RsBasicSecret
            | Attribute::OAuth2RsTokenKey
            | Attribute::PrimaryCredential
            | Attribute::PrivateCookieKey
            | Attribute::RadiusSecret
            | Attribute::Rs256PrivateKeyDer
            | Attribute::ScimTargetBearerToken
            | Attribute::SyncCookie
            | Attribute::TotpImport
            | Attribute::UnixPassword
    )
}

/// The value (or values) of an attribute, for the logs.
pub(crate) struct Loggable<'a, T: ?Sized>(pub(crate) &'a Attribute, pub(crate) &'a T);

impl<T: fmt::Debug + ?Sized> fmt::Debug for Loggable<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if holds_secrets(self.0) {
            f.write_str("<redacted>")
        } else {
            self.1.fmt(f)
        }
    }
}

/// The attributes of an entry, for the logs.
pub(crate) struct LoggableAttrs<'a, T>(pub(crate) &'a BTreeMap<Attribute, T>);

impl<T: fmt::Debug> fmt::Debug for LoggableAttrs<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.0
                    .iter()
                    .map(|(attr, value)| (attr, Loggable(attr, value))),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::holds_secrets;
    use crate::prelude::*;
    use crate::schema::SchemaTransaction;
    use crate::server::assert::EntryAssertion;
    use crate::value::{CredUpdateSessionPerms, IntentTokenState};
    use crate::valueset::{ValueSetIntentToken, ValueSetSecret};
    use kubidm_proto::internal::{CreateRequest, Modify as ProtoModify, ModifyRequest};
    use kubidm_proto::internal::{Filter as ProtoFilter, ModifyList as ProtoModifyList};
    use kubidm_proto::v1::Entry as ProtoEntry;
    use std::collections::BTreeMap;

    const SECRET: &str = "correct-horse-battery";

    fn assert_redacted(output: &str, attr: &Attribute) {
        assert!(!output.contains(SECRET), "{attr}: {output}");
        assert!(output.contains(&format!("{attr:?}")), "{attr}: {output}");
        assert!(output.contains("<redacted>"), "{attr}: {output}");
    }

    /// Attributes whose syntax is for secrets are all known, new ones too.
    #[qs_test]
    async fn secret_syntaxes_are_redacted(server: &QueryServer) {
        let read = server.read().await.expect("read");
        let mut found = 0;
        for attr in read.get_schema().get_attributes().values() {
            if matches!(
                attr.syntax,
                SyntaxType::ApplicationPassword
                    | SyntaxType::Credential
                    | SyntaxType::EcKeyPrivate
                    | SyntaxType::IntentToken
                    | SyntaxType::JwsKeyEs256
                    | SyntaxType::JwsKeyRs256
                    | SyntaxType::KeyInternal
                    | SyntaxType::Message
                    | SyntaxType::PrivateBinary
                    | SyntaxType::SecretUtf8String
                    | SyntaxType::TotpSecret
            ) {
                assert!(holds_secrets(&attr.name), "{}", attr.name);
                found += 1;
            }
        }
        assert!(found > 0);
        assert!(!holds_secrets(&Attribute::Name));
    }

    /// The events of the generic API, as they are logged at trace level.
    #[qs_test]
    async fn events_have_names_but_no_secrets(server: &QueryServer) {
        let mut write = server
            .write(duration_from_epoch_now())
            .await
            .expect("write");
        let secrets = [
            Attribute::OAuth2ClientSecret,
            Attribute::PasswordImport,
            Attribute::UnixPasswordImport,
        ];

        for attr in secrets {
            let entry = ProtoEntry {
                attrs: BTreeMap::from([
                    ("name".to_string(), vec!["visible_name".to_string()]),
                    (attr.to_string(), vec![SECRET.to_string()]),
                ]),
            };
            let create = CreateEvent::from_message(
                Identity::from_internal(),
                &CreateRequest::new(vec![entry]),
                &mut write,
            )
            .expect("create event");
            for output in [format!("{create:?}"), format!("{create:#?}")] {
                assert_redacted(&output, &attr);
                assert!(output.contains("visible_name"), "{output}");
            }

            let modify = ModifyEvent::from_message(
                Identity::from_internal(),
                &ModifyRequest::new(
                    ProtoFilter::Eq("name".to_string(), "visible_name".to_string()),
                    ProtoModifyList::new_list(vec![
                        ProtoModify::Purged(attr.to_string()),
                        ProtoModify::Present(attr.to_string(), SECRET.to_string()),
                        ProtoModify::Present(
                            "description".to_string(),
                            "visible_description".to_string(),
                        ),
                    ]),
                ),
                &mut write,
            )
            .expect("modify event");
            for output in [format!("{modify:?}"), format!("{modify:#?}")] {
                assert_redacted(&output, &attr);
                assert!(output.contains("visible_name"), "{output}");
                assert!(output.contains("visible_description"), "{output}");
            }
        }
    }

    #[test]
    fn every_form_of_a_change_is_redacted() {
        let attr = Attribute::CredentialUpdateIntentToken;
        let state = IntentTokenState::Valid {
            max_ttl: Duration::from_secs(1),
            perms: CredUpdateSessionPerms {
                ext_cred_portal_can_view: false,
                primary_can_edit: true,
                passkeys_can_edit: true,
                attested_passkeys_can_edit: true,
                unixcred_can_edit: false,
                sshpubkey_can_edit: false,
            },
            issuer: None,
        };
        let partial = PartialValue::IntentToken(SECRET.to_string());
        let set: ValueSet = ValueSetIntentToken::new(SECRET.to_string(), state.clone());

        for change in [
            Modify::Present(attr.clone(), Value::IntentToken(SECRET.to_string(), state)),
            Modify::Removed(attr.clone(), partial.clone()),
            Modify::Assert(attr.clone(), partial.clone()),
            Modify::Set(attr.clone(), set.clone()),
        ] {
            assert_redacted(&format!("{change:?}"), &attr);
        }

        let assertion = EntryAssertion::Present {
            target: UUID_ADMIN,
            attrs: BTreeMap::from([(attr.clone(), Some(set))]),
        };
        assert_redacted(&format!("{assertion:#?}"), &attr);

        let filter = filter!(f_eq(attr.clone(), partial));
        let output = format!("{filter:?}");
        assert!(!output.contains(SECRET), "{output}");
        assert!(output.contains(attr.as_str()), "{output}");
    }

    /// Other secrets have a type that does not show them either.
    #[test]
    fn entry_is_redacted() {
        let mut entry = EntryInitNew::new();
        entry.set_ava_set(
            &Attribute::OAuth2RsBasicSecret,
            ValueSetSecret::new(SECRET.to_string()),
        );
        entry.add_ava(Attribute::Name, Value::new_iname("visible_name"));
        let output = format!("{entry:?}");
        assert_redacted(&output, &Attribute::OAuth2RsBasicSecret);
        assert!(output.contains("visible_name"), "{output}");
    }
}
