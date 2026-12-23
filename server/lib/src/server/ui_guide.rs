//! Kubidm: whether a person wants the guide of the web interface, which explains security
//! settings in plain language. Whoever turns it off for good finds it off in every browser, so
//! the choice is stored on the account, in `ui_guide_hidden`.
//!
//! The attribute is on the upstream class `person` (`schema::kubidm_extend_upstream_classes`),
//! not on a class of its own. Replication keeps only the newest value of `class`, all of it. With
//! an own class, a click in the web interface could undo a class that an administrator adds on
//! another replica at the same time.
//!
//! An ordinary session has to do, but the access controls only let a privileged session change
//! anything. They stay as they are: no profile grants the attribute, and
//! [`QueryServerWriteTransaction::ui_guide_set_hidden`] is the only way to write it. It takes no
//! target. It writes this attribute, to the person whose session asks, and nothing else.
//!
//! Only a session that this person signed in to counts, whatever it may change otherwise. That
//! leaves out anonymous, service accounts (their API tokens and their sessions), client
//! certificates, external sync and the server itself. A credential reset has no identity, so it
//! can't get here. A session that this server has no record of yet, as right after signing in on
//! another replica, is refused too.
//!
//! An external sync does not own the attribute, so a person that it manages can choose as well.

use crate::prelude::*;
use crate::schema::SchemaAttribute;
use crate::value::SessionState;

pub(crate) fn schema_attribute() -> SchemaAttribute {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_UI_GUIDE_HIDDEN,
        name: Attribute::UiGuideHidden,
        description: "This person does not want the guide of the web interface. Absent means \
                      that it is shown"
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    }
}

/// The choice on `entry`, or `None` if `session_id` is not a session that a person signed in to
/// with this entry.
fn choice(entry: &EntrySealedCommitted, session_id: Uuid) -> Option<bool> {
    let signed_in = entry.attribute_equality(Attribute::Class, &EntryClass::Person.into())
        && entry
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .and_then(|sessions| sessions.get(&session_id))
            .is_some_and(|session| !matches!(session.state, SessionState::RevokedAt(_)));

    signed_in.then(|| {
        entry
            .get_ava_single_bool(Attribute::UiGuideHidden)
            .unwrap_or_default()
    })
}

impl Identity {
    /// Whether this person turned the guide of the web interface off. `None` if the choice can't
    /// be stored for this session, see [`crate::server::ui_guide`].
    pub fn ui_guide_hidden(&self) -> Option<bool> {
        self.get_user_entry()
            .and_then(|entry| choice(&entry, self.get_session_id()))
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Store whether this person wants the guide of the web interface. Returns whether that
    /// changed anything: if not, nothing was written, and there is nothing to commit.
    ///
    /// `ident` must have been validated in this transaction, which refuses expired accounts and
    /// sessions. Fails with [`OperationError::AccessDenied`] where
    /// [`Identity::ui_guide_hidden`] is `None`.
    #[instrument(level = "debug", skip_all)]
    pub fn ui_guide_set_hidden(
        &mut self,
        ident: &Identity,
        hidden: bool,
    ) -> Result<bool, OperationError> {
        let Some(current) = ident.ui_guide_hidden() else {
            security_access!(%ident, "denied ❌ - not a session that a person signed in to");
            return Err(OperationError::AccessDenied);
        };
        if current == hidden {
            return Ok(false);
        }

        // Shown is the default, so it is not stored.
        let modlist = if hidden {
            ModifyList::new_purge_and_set(Attribute::UiGuideHidden, Value::Bool(true))
        } else {
            ModifyList::new_purge(Attribute::UiGuideHidden)
        };
        self.internal_modify_uuid(ident.get_uuid(), &modlist)
            .map(|()| true)
    }
}
