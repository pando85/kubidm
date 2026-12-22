//! Kubidm: branding settings of the web UI, stored on the domain entry.
//!
//! The upstream `domain_display_name` and `image` attributes keep their meaning and hold
//! the product name and the logo. The fork adds the attributes of [`schema_attributes`]
//! for what upstream has no setting for.
//!
//! The settings are optional. What an unset one falls back to (the `[branding]` section of
//! `server.toml`, then a built-in default) is decided by the web server, not here.

use std::collections::BTreeMap;

use kubidm_proto::branding::{BrandingImage, BrandingSetting, BrandingUpdate};
use kubidm_proto::internal::ImageValue;

use crate::prelude::*;
use crate::schema::{SchemaAttribute, SchemaClass};

/// The branding stored on the domain entry. Public, like the rest of `DomainInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredBranding {
    settings: BTreeMap<BrandingSetting, String>,
    images: BTreeMap<BrandingImage, ImageValue>,
}

impl StoredBranding {
    pub fn setting(&self, setting: BrandingSetting) -> Option<&str> {
        self.settings.get(&setting).map(String::as_str)
    }

    pub fn image(&self, image: BrandingImage) -> Option<&ImageValue> {
        self.images.get(&image)
    }

    /// Read the branding of the domain entry. A stored value that does not validate, which
    /// only replication can bring in, is ignored: it must not reach a page.
    pub(crate) fn from_entry(entry: &EntrySealedCommitted) -> Self {
        let settings = BrandingSetting::ALL
            .into_iter()
            .filter_map(|setting| {
                let value = entry.get_ava_single_utf8(setting.attribute())?;
                // The display name keeps its upstream meaning, which has no restrictions.
                if setting == BrandingSetting::DisplayName {
                    return Some((setting, value.to_string()));
                }
                setting
                    .validate(value)
                    .inspect_err(|reason| warn!(%reason, "Ignoring an invalid branding setting"))
                    .ok()
                    .map(|value| (setting, value))
            })
            .collect();
        let images = BrandingImage::ALL
            .into_iter()
            // The logo is the upstream domain image, see `DomainInfo::image`.
            .filter(|image| *image != BrandingImage::Logo)
            .filter_map(|image| {
                entry
                    .get_ava_single_image(image.attribute())
                    .map(|value| (image, value))
            })
            .collect();
        StoredBranding { settings, images }
    }
}

/// Refuse a branding setting of `post` that is invalid, unless `pre` already had it.
pub(crate) fn validate_change<T>(
    pre: Option<&EntrySealedCommitted>,
    post: &Entry<EntryInvalid, T>,
) -> Result<(), OperationError> {
    BrandingSetting::ALL
        .into_iter()
        .filter(|setting| *setting != BrandingSetting::DisplayName)
        .try_for_each(|setting| {
            let attr = setting.attribute();
            let Some(value) = post.get_ava_single_utf8(&attr) else {
                return Ok(());
            };
            if pre.and_then(|pre| pre.get_ava_single_utf8(&attr)) == Some(value) {
                return Ok(());
            }
            setting.validate(value).map(|_| ()).map_err(|reason| {
                error!(%reason, "Refusing an invalid branding setting");
                OperationError::InvalidAttribute(reason)
            })
        })
}

/// The modifications of the domain entry that apply `update`. Every value is validated.
pub fn update_modlist(
    update: &BrandingUpdate,
) -> Result<ModifyList<ModifyInvalid>, OperationError> {
    if update.settings.is_empty() {
        return Err(OperationError::EmptyRequest);
    }
    let mut mods = Vec::with_capacity(update.settings.len() * 2);
    for (setting, value) in &update.settings {
        let attr = setting.attribute();
        mods.push(Modify::Purged(attr.clone()));
        if let Some(value) = value {
            let value = setting
                .validate(value)
                .map_err(OperationError::InvalidAttribute)?;
            mods.push(Modify::Present(attr, Value::new_utf8(value)));
        }
    }
    Ok(ModifyList::new_list(mods))
}

/// The fork's branding attributes.
pub(crate) fn schema_attributes() -> Vec<SchemaAttribute> {
    [
        (
            UUID_SCHEMA_ATTR_BRANDING_PRIMARY_COLOR,
            Attribute::BrandingPrimaryColor,
            "The primary brand colour of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_PRIMARY_COLOR_DARK,
            Attribute::BrandingPrimaryColorDark,
            "The primary brand colour of the web UI in dark mode",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_ACCENT_COLOR,
            Attribute::BrandingAccentColor,
            "The accent brand colour of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_ACCENT_COLOR_DARK,
            Attribute::BrandingAccentColorDark,
            "The accent brand colour of the web UI in dark mode",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_NAVBAR_COLOR,
            Attribute::BrandingNavbarColor,
            "The navigation bar colour of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_NAVBAR_COLOR_DARK,
            Attribute::BrandingNavbarColorDark,
            "The navigation bar colour of the web UI in dark mode",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_LINK_COLOR,
            Attribute::BrandingLinkColor,
            "The link colour of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_LINK_COLOR_DARK,
            Attribute::BrandingLinkColorDark,
            "The link colour of the web UI in dark mode",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_COLOR_MODE,
            Attribute::BrandingColorMode,
            "The colour mode of the web UI: light, dark or auto",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_LOGIN_HEADING,
            Attribute::BrandingLoginHeading,
            "The heading of the login page",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_LOGIN_NOTICE,
            Attribute::BrandingLoginNotice,
            "The notice shown on the login page",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_SUPPORT_URL,
            Attribute::BrandingSupportUrl,
            "The support link of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_PRIVACY_URL,
            Attribute::BrandingPrivacyUrl,
            "The privacy policy link of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_TERMS_URL,
            Attribute::BrandingTermsUrl,
            "The terms of service link of the web UI",
            SyntaxType::Utf8String,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_LOGO_DARK,
            Attribute::BrandingLogoDark,
            "The logo of the web UI in dark mode",
            SyntaxType::Image,
        ),
        (
            UUID_SCHEMA_ATTR_BRANDING_FAVICON,
            Attribute::BrandingFavicon,
            "The favicon of the web UI",
            SyntaxType::Image,
        ),
    ]
    .into_iter()
    .map(|(uuid, name, description, syntax)| SchemaAttribute {
        uuid,
        name,
        description: description.to_string(),
        syntax,
        ..Default::default()
    })
    .collect()
}

/// The names of the fork's branding attributes.
pub(crate) fn attributes() -> Vec<Attribute> {
    schema_attributes()
        .into_iter()
        .map(|attr| attr.name)
        .collect()
}

/// Allow the branding attributes on the upstream `domain_info` class. The upstream
/// definition of the loaded domain level is extended rather than replaced, so that an
/// upstream change of the class is never lost.
pub(crate) fn extend_schema_classes(classes: &mut [SchemaClass]) {
    let domain_info = AttrString::from(EntryClass::DomainInfo);
    for class in classes.iter_mut().filter(|class| class.name == domain_info) {
        class.systemmay.extend(attributes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(settings: &[(BrandingSetting, Option<&str>)]) -> BrandingUpdate {
        BrandingUpdate {
            settings: settings
                .iter()
                .map(|(setting, value)| (*setting, value.map(str::to_string)))
                .collect(),
        }
    }

    fn apply(
        txn: &mut QueryServerWriteTransaction<'_>,
        who: Uuid,
        modlist: &ModifyList<ModifyInvalid>,
    ) -> Result<(), OperationError> {
        let entry = txn.internal_search_uuid(who)?;
        let ident = Identity::from_impersonate_entry_readwrite(entry);
        let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_DOMAIN_INFO)));
        txn.impersonate_modify(&filter, &filter, modlist, &ident)
    }

    /// Every attribute has a setting or an image, and the other way round.
    #[test]
    fn attributes_match_the_settings() {
        let upstream = [Attribute::DomainDisplayName, Attribute::Image];
        let mut named: Vec<Attribute> = BrandingSetting::ALL
            .into_iter()
            .map(BrandingSetting::attribute)
            .chain(BrandingImage::ALL.into_iter().map(BrandingImage::attribute))
            .filter(|attr| !upstream.contains(attr))
            .collect();
        named.sort();
        let mut attrs = attributes();
        attrs.sort();
        assert_eq!(named, attrs);
    }

    #[qs_test]
    async fn test_branding_set_and_reset(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        let set = update(&[
            (BrandingSetting::PrimaryColor, Some("#ABCDEF")),
            (BrandingSetting::LoginNotice, Some("Authorised use only")),
            (
                BrandingSetting::SupportUrl,
                Some("https://help.example.com"),
            ),
            (BrandingSetting::DisplayName, Some("Example ID")),
        ]);
        apply(&mut txn, UUID_ADMIN, &update_modlist(&set).unwrap()).expect("set failed");
        txn.commit().expect("commit failed");

        let read = server.read().await.unwrap();
        let branding = read.domain_info().branding();
        assert_eq!(
            branding.setting(BrandingSetting::PrimaryColor),
            Some("#abcdef")
        );
        assert_eq!(
            branding.setting(BrandingSetting::SupportUrl),
            Some("https://help.example.com/")
        );
        assert_eq!(
            branding.setting(BrandingSetting::DisplayName),
            Some("Example ID")
        );
        assert_eq!(read.domain_info().display_name(), "Example ID");
        assert_eq!(branding.setting(BrandingSetting::AccentColor), None);
        drop(read);

        // Reset everything. Settings that were never set can be reset as well.
        let mut txn = server.write(ct).await.unwrap();
        let reset = update(&BrandingSetting::ALL.map(|setting| (setting, None)));
        apply(&mut txn, UUID_ADMIN, &update_modlist(&reset).unwrap()).expect("reset failed");
        txn.commit().expect("commit failed");
        let read = server.read().await.unwrap();
        assert_eq!(read.domain_info().branding(), &StoredBranding::default());
        assert!(read.domain_info().display_name().starts_with("Kubidm "));
    }

    #[test]
    fn update_is_validated() {
        assert_eq!(
            update_modlist(&BrandingUpdate::default()).err(),
            Some(OperationError::EmptyRequest)
        );
        assert!(matches!(
            update_modlist(&update(&[(
                BrandingSetting::DisplayName,
                Some("<script>alert(1)</script>")
            )])),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    /// The generic attribute operations bypass `update_modlist`, not the validation.
    #[qs_test]
    async fn test_branding_generic_writes_are_validated(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        for (attr, value) in [
            (Attribute::BrandingPrimaryColor, "red;}body{display:none"),
            (Attribute::BrandingColorMode, "dark\" onload=\"x"),
            (Attribute::BrandingLoginHeading, "<script>alert(1)</script>"),
            (Attribute::BrandingTermsUrl, "javascript:alert(1)"),
        ] {
            let modlist = ModifyList::new_purge_and_set(attr, Value::new_utf8s(value));
            assert!(
                matches!(
                    apply(&mut txn, UUID_ADMIN, &modlist),
                    Err(OperationError::InvalidAttribute(_))
                ),
                "{value}"
            );
        }
    }

    #[qs_test]
    async fn test_branding_access(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let modlist =
            update_modlist(&update(&[(BrandingSetting::LoginHeading, Some("Welcome"))])).unwrap();
        // The administrator of accounts and groups does not manage the domain.
        for who in [UUID_IDM_ADMIN, UUID_ANONYMOUS] {
            // The domain entry is not even visible to them for the change.
            assert!(
                matches!(
                    apply(&mut txn, who, &modlist),
                    Err(OperationError::AccessDenied | OperationError::NoMatchingEntries)
                ),
                "{who}"
            );
        }
        apply(&mut txn, UUID_ADMIN, &modlist).expect("domain_admins must be allowed");

        let mut visible = |who: Uuid| {
            let entry = txn.internal_search_uuid(who).expect("no such account");
            txn.impersonate_search_ext_uuid(
                UUID_DOMAIN_INFO,
                &Identity::from_impersonate_entry_readwrite(entry),
            )
            .is_ok_and(|entry| entry.attribute_pres(Attribute::BrandingLoginHeading))
        };
        assert!(visible(UUID_ADMIN));
        assert!(!visible(UUID_ANONYMOUS));
    }

    /// Replication does not validate: what it may bring in never reaches a page, and does
    /// not get in the way of unrelated changes.
    #[test]
    fn invalid_stored_values_are_ignored() {
        let entry = entry_init!(
            (Attribute::Class, EntryClass::DomainInfo.to_value()),
            (Attribute::Uuid, Value::Uuid(UUID_DOMAIN_INFO)),
            (
                Attribute::BrandingPrimaryColor,
                Value::new_utf8s("url(https://evil.example.com)")
            ),
            (Attribute::BrandingLinkColor, Value::new_utf8s("#010203"))
        )
        .into_sealed_committed();
        let branding = StoredBranding::from_entry(&entry);
        assert_eq!(branding.setting(BrandingSetting::PrimaryColor), None);
        assert_eq!(
            branding.setting(BrandingSetting::LinkColor),
            Some("#010203")
        );

        let unchanged = entry.clone().into_invalid();
        assert_eq!(validate_change(Some(&entry), &unchanged), Ok(()));
        assert!(validate_change(None, &unchanged).is_err());
    }
}
