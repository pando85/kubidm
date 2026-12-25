//! Kubidm: who may see how this server is doing.
//!
//! That the backups fail, or that the audit events get lost, helps an attacker, so it is only
//! for the people who operate the server. There is no access profile about that. This takes the
//! right to read the state of the keys of the domain, which among the built-in groups only
//! `domain_admins` has, and with it `system_admins`.

use crate::prelude::*;
use crate::server::access::AccessControlsTransaction;
use crate::server::directory::allows;
use std::collections::BTreeSet;

impl QueryServerReadTransaction<'_> {
    /// Whether this account may see the state of this server. See the module documentation.
    #[instrument(level = "debug", skip_all)]
    pub fn may_operate_server(&mut self, ident: &Identity) -> Result<bool, OperationError> {
        if ident.get_user_entry().is_none() {
            return Ok(false);
        }
        let domain = self.internal_search_uuid(UUID_DOMAIN_INFO)?;
        let right = Attribute::KeyInternalData;
        Ok(self
            .get_accesscontrols()
            .effective_permission_check(ident, Some(BTreeSet::from([right.clone()])), &[domain])?
            .iter()
            .any(|may| allows(&may.search, &right)))
    }

    /// The uuid of this server if this account may see the state of it.
    pub fn operated_server(&mut self, ident: &Identity) -> Result<Uuid, OperationError> {
        if self.may_operate_server(ident)? {
            self.get_be_txn().get_db_s_uuid()
        } else {
            security_info!("Denied the state of the server");
            Err(OperationError::AccessDenied)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READER: Uuid = Uuid::from_u128(0x2f20_0000_0000_4000_8000_0000_0000_0001);

    async fn may(server: &QueryServer, uuid: Uuid) -> bool {
        let mut txn = server.read().await.expect("read");
        let entry = txn.internal_search_uuid(uuid).expect("an account");
        let ident = Identity::from_impersonate_entry_readonly(entry);
        let may = txn.may_operate_server(&ident).expect("a check");
        assert_eq!(txn.operated_server(&ident).is_ok(), may);
        if !may {
            assert_eq!(
                txn.operated_server(&ident),
                Err(OperationError::AccessDenied)
            );
        }
        may
    }

    #[qs_test]
    async fn test_only_domain_admins_may_operate_the_server(server: &QueryServer) {
        assert!(may(server, UUID_ADMIN).await);
        for other in [UUID_IDM_ADMIN, UUID_ANONYMOUS] {
            assert!(!may(server, other).await, "{other}");
        }

        let mut txn = server
            .write(duration_from_epoch_now())
            .await
            .expect("write");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("reader")),
            (Attribute::DisplayName, Value::new_utf8s("reader")),
            (Attribute::Uuid, Value::Uuid(READER))
        )])
        .expect("create");
        // Every built-in group that people are put in.
        let groups: Vec<Uuid> = txn
            .internal_search(filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::Group.into()),
                f_andnot(f_eq(Attribute::Class, EntryClass::DynGroup.into()))
            ])))
            .expect("groups")
            .iter()
            .map(|group| group.get_uuid())
            .collect();
        txn.commit().expect("commit");
        assert!(groups.len() > 20);
        assert!(!may(server, READER).await);

        for group in groups {
            let member = Value::ReferN(READER);
            let mut txn = server
                .write(duration_from_epoch_now())
                .await
                .expect("write");
            txn.internal_modify_uuid(
                group,
                &ModifyList::new_append(Attribute::Member, member.clone()),
            )
            .expect("add");
            txn.commit().expect("commit");
            assert_eq!(
                may(server, READER).await,
                [UUID_DOMAIN_ADMINS, UUID_SYSTEM_ADMINS].contains(&group),
                "{group}"
            );
            let mut txn = server
                .write(duration_from_epoch_now())
                .await
                .expect("write");
            txn.internal_modify_uuid(
                group,
                &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(READER)),
            )
            .expect("remove");
            txn.commit().expect("commit");
        }
    }
}
