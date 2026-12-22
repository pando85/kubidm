//! Kubidm: the branding settings of the web UI.
//!
//! The names, the validation and the wire types are shared by the server (API and
//! `server.toml`), the client SDK and the CLI. The values end up on unauthenticated pages,
//! so every setting is validated strictly and none of them can hold markup.

use crate::attribute::Attribute;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use url::Url;
use utoipa::ToSchema;

/// The maximum length, in characters, of the display name and the login page heading.
pub const BRANDING_HEADING_MAX_CHARS: usize = 100;
/// The maximum length, in characters, of the login page notice.
pub const BRANDING_NOTICE_MAX_CHARS: usize = 1000;
/// The maximum length, in bytes, of a link.
pub const BRANDING_URL_MAX_BYTES: usize = 2048;

/// A branding setting that holds text. Every setting has the same name in the API, the CLI
/// and the `[branding]` section of `server.toml`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
    ValueEnum,
)]
#[serde(rename_all = "snake_case")]
#[clap(rename_all = "snake_case")]
pub enum BrandingSetting {
    /// The product name: the upstream domain display name.
    DisplayName,
    PrimaryColor,
    PrimaryColorDark,
    AccentColor,
    AccentColorDark,
    NavbarColor,
    NavbarColorDark,
    LinkColor,
    LinkColorDark,
    /// `light`, `dark` or `auto` (follow the operating system).
    ColorMode,
    LoginHeading,
    LoginNotice,
    SupportUrl,
    PrivacyUrl,
    TermsUrl,
}

impl BrandingSetting {
    pub const ALL: [Self; 15] = [
        Self::DisplayName,
        Self::PrimaryColor,
        Self::PrimaryColorDark,
        Self::AccentColor,
        Self::AccentColorDark,
        Self::NavbarColor,
        Self::NavbarColorDark,
        Self::LinkColor,
        Self::LinkColorDark,
        Self::ColorMode,
        Self::LoginHeading,
        Self::LoginNotice,
        Self::SupportUrl,
        Self::PrivacyUrl,
        Self::TermsUrl,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisplayName => "display_name",
            Self::PrimaryColor => "primary_color",
            Self::PrimaryColorDark => "primary_color_dark",
            Self::AccentColor => "accent_color",
            Self::AccentColorDark => "accent_color_dark",
            Self::NavbarColor => "navbar_color",
            Self::NavbarColorDark => "navbar_color_dark",
            Self::LinkColor => "link_color",
            Self::LinkColorDark => "link_color_dark",
            Self::ColorMode => "color_mode",
            Self::LoginHeading => "login_heading",
            Self::LoginNotice => "login_notice",
            Self::SupportUrl => "support_url",
            Self::PrivacyUrl => "privacy_url",
            Self::TermsUrl => "terms_url",
        }
    }

    /// The attribute of the domain entry that stores this setting.
    pub const fn attribute(self) -> Attribute {
        match self {
            Self::DisplayName => Attribute::DomainDisplayName,
            Self::PrimaryColor => Attribute::BrandingPrimaryColor,
            Self::PrimaryColorDark => Attribute::BrandingPrimaryColorDark,
            Self::AccentColor => Attribute::BrandingAccentColor,
            Self::AccentColorDark => Attribute::BrandingAccentColorDark,
            Self::NavbarColor => Attribute::BrandingNavbarColor,
            Self::NavbarColorDark => Attribute::BrandingNavbarColorDark,
            Self::LinkColor => Attribute::BrandingLinkColor,
            Self::LinkColorDark => Attribute::BrandingLinkColorDark,
            Self::ColorMode => Attribute::BrandingColorMode,
            Self::LoginHeading => Attribute::BrandingLoginHeading,
            Self::LoginNotice => Attribute::BrandingLoginNotice,
            Self::SupportUrl => Attribute::BrandingSupportUrl,
            Self::PrivacyUrl => Attribute::BrandingPrivacyUrl,
            Self::TermsUrl => Attribute::BrandingTermsUrl,
        }
    }

    /// Check `value` and return it in its normal form: colours in lower case, links as
    /// serialised by the URL parser.
    pub fn validate(self, value: &str) -> Result<String, String> {
        match self {
            Self::DisplayName | Self::LoginHeading => {
                validate_text(value, BRANDING_HEADING_MAX_CHARS)
            }
            Self::LoginNotice => validate_text(value, BRANDING_NOTICE_MAX_CHARS),
            Self::PrimaryColor
            | Self::PrimaryColorDark
            | Self::AccentColor
            | Self::AccentColorDark
            | Self::NavbarColor
            | Self::NavbarColorDark
            | Self::LinkColor
            | Self::LinkColorDark => validate_color(value),
            Self::ColorMode => match value {
                "light" | "dark" | "auto" => Ok(value.to_string()),
                _ => Err("must be light, dark or auto".to_string()),
            },
            Self::SupportUrl | Self::PrivacyUrl | Self::TermsUrl => validate_url(value),
        }
        .map_err(|reason| format!("{self}: {reason}"))
    }
}

impl fmt::Display for BrandingSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BrandingSetting {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|setting| setting.as_str() == name)
            .ok_or_else(|| format!("unknown branding setting {name:?}"))
    }
}

/// A branding setting that holds an image.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
    ValueEnum,
)]
#[serde(rename_all = "snake_case")]
#[clap(rename_all = "snake_case")]
pub enum BrandingImage {
    /// The logo: the upstream domain image.
    Logo,
    /// The logo in dark mode.
    LogoDark,
    Favicon,
}

impl BrandingImage {
    pub const ALL: [Self; 3] = [Self::Logo, Self::LogoDark, Self::Favicon];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logo => "logo",
            Self::LogoDark => "logo_dark",
            Self::Favicon => "favicon",
        }
    }

    /// The attribute of the domain entry that stores this image.
    pub const fn attribute(self) -> Attribute {
        match self {
            Self::Logo => Attribute::Image,
            Self::LogoDark => Attribute::BrandingLogoDark,
            Self::Favicon => Attribute::BrandingFavicon,
        }
    }
}

impl fmt::Display for BrandingImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BrandingImage {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|image| image.as_str() == name)
            .ok_or_else(|| format!("unknown branding image {name:?}"))
    }
}

/// The effective branding of a server. Public: unauthenticated pages show it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BrandingInfo {
    /// The value of every setting that has one. The web UI uses its built-in style or shows
    /// nothing for a setting that is absent.
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub settings: BTreeMap<BrandingSetting, String>,
    /// The images that replace a built-in one, served at `/ui/images/branding/{image}`.
    pub images: BTreeSet<BrandingImage>,
}

/// A change of the stored branding settings: a value sets the setting, `null` resets it to
/// the server's default, and a setting that is absent is left alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct BrandingUpdate {
    #[schema(value_type = std::collections::HashMap<String, Option<String>>)]
    pub settings: BTreeMap<BrandingSetting, Option<String>>,
}

/// `#rrggbb` only: no names, functions or variables, so a colour is always safe in CSS.
fn validate_color(value: &str) -> Result<String, String> {
    match value.strip_prefix('#') {
        Some(hex) if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(value.to_ascii_lowercase())
        }
        _ => Err("must be a colour in the form #rrggbb".to_string()),
    }
}

/// A single line of plain text.
fn validate_text(value: &str, max_chars: usize) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err("must not be empty".to_string());
    }
    if value.chars().count() > max_chars {
        return Err(format!("must be at most {max_chars} characters long"));
    }
    if value.contains(['<', '>']) {
        return Err("must be plain text, without < or >".to_string());
    }
    // Besides control characters, refuse the line separators and the characters that
    // reorder or hide the text around them, which could disguise what a page says.
    if value.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{feff}'
                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(
            "must be a single line without control or text direction characters".to_string(),
        );
    }
    Ok(value.trim().to_string())
}

/// An absolute `https` link without credentials.
fn validate_url(value: &str) -> Result<String, String> {
    // The URL parser drops or encodes these: refuse them instead of guessing the intent.
    if value.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
    }) {
        return Err("must not contain spaces, quotes, backslashes, < or >".to_string());
    }
    let url = Url::parse(value).map_err(|err| format!("must be an absolute https URL: {err}"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err("must be an https URL".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials".to_string());
    }
    let url = String::from(url);
    if url.len() > BRANDING_URL_MAX_BYTES {
        return Err(format!(
            "must be at most {BRANDING_URL_MAX_BYTES} bytes long"
        ));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_match_serde() {
        for setting in BrandingSetting::ALL {
            assert_eq!(setting.as_str().parse(), Ok(setting));
            assert_eq!(
                serde_json::to_value(setting).ok(),
                Some(setting.as_str().into())
            );
        }
        for image in BrandingImage::ALL {
            assert_eq!(image.as_str().parse(), Ok(image));
            assert_eq!(
                serde_json::to_value(image).ok(),
                Some(image.as_str().into())
            );
        }
        assert!("custom_css".parse::<BrandingSetting>().is_err());
    }

    #[test]
    fn colors_are_strict() {
        let color = BrandingSetting::PrimaryColor;
        assert_eq!(color.validate("#1A2b3C"), Ok("#1a2b3c".to_string()));
        for bad in [
            "",
            "#fff",
            "#12345",
            "#1234567",
            "#12345g",
            "123456",
            "red",
            " #123456",
            "#123456 ",
            "#123456;}body{display:none",
            "#123456\n",
            "rgb(0,0,0)",
            "url(https://evil.example.com)",
            "var(--x)",
            "#１２３４５６",
            "</style><script>alert(1)</script>",
        ] {
            assert!(color.validate(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn color_mode_is_an_enumeration() {
        for good in ["light", "dark", "auto"] {
            assert!(BrandingSetting::ColorMode.validate(good).is_ok());
        }
        for bad in ["", "Dark", "dark\" onload=\"alert(1)", "blue"] {
            assert!(BrandingSetting::ColorMode.validate(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn links_are_https_only() {
        let link = BrandingSetting::SupportUrl;
        assert_eq!(
            link.validate("https://help.example.com/a?b=c&d=e#f"),
            Ok("https://help.example.com/a?b=c&d=e#f".to_string())
        );
        assert_eq!(
            link.validate("HTTPS://Help.Example.com"),
            Ok("https://help.example.com/".to_string())
        );
        for bad in [
            "",
            "/support",
            "//evil.example.com",
            "help.example.com",
            "http://help.example.com",
            "mailto:help@example.com",
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java\nscript:alert(1)",
            " https://help.example.com",
            "data:text/html,<script>alert(1)</script>",
            "https://",
            "https://user:pass@example.com",
            "https://example.com@evil.example.com",
            "https://example.com/\" onclick=\"alert(1)",
            "https://example.com/'x",
            "https://example.com/<b>",
            "https:\\\\example.com",
        ] {
            assert!(link.validate(bad).is_err(), "{bad:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(BRANDING_URL_MAX_BYTES));
        assert!(link.validate(&long).is_err());
        // The limit holds for the stored form: the parser expands what it encodes.
        let expands = format!("https://example.com/{}", "é".repeat(1000));
        assert!(expands.len() < BRANDING_URL_MAX_BYTES + 20);
        assert!(link.validate(&expands).is_err());
    }

    #[test]
    fn text_is_plain_and_bounded() {
        let heading = BrandingSetting::LoginHeading;
        assert_eq!(
            heading.validate(" Bienvenue à l'école & co 🦀 "),
            Ok("Bienvenue à l'école & co 🦀".to_string())
        );
        assert!(heading.validate(&"é".repeat(100)).is_ok());
        assert!(heading.validate(&"é".repeat(101)).is_err());
        assert!(BrandingSetting::LoginNotice
            .validate(&"a".repeat(1000))
            .is_ok());
        assert!(BrandingSetting::LoginNotice
            .validate(&"a".repeat(1001))
            .is_err());
        for bad in [
            "",
            "  ",
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "a > b",
            "two\nlines",
            "tab\there",
            "nul\0",
            "\u{1b}[31mred",
            "evil\u{202e}txt",
            "line\u{2028}separator",
        ] {
            assert!(heading.validate(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn update_distinguishes_reset_from_absent() {
        let update: BrandingUpdate =
            serde_json::from_str(r##"{"primary_color":"#112233","login_notice":null}"##)
                .unwrap_or_default();
        assert_eq!(update.settings.len(), 2);
        assert_eq!(
            update.settings.get(&BrandingSetting::LoginNotice),
            Some(&None)
        );
        assert!(serde_json::from_str::<BrandingUpdate>(r#"{"custom_css":"x"}"#).is_err());
    }
}
