//! Kubidm: branding settings of the web UI, stored on the domain entry.
//!
//! The upstream `domain_display_name` and `image` attributes keep their meaning and hold
//! the product name and the logo. The fork adds the attributes of [`schema_attributes`]
//! for what upstream has no setting for.

use crate::prelude::*;
use crate::schema::{SchemaAttribute, SchemaClass};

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
