//! Kubidm: the `[branding]` section of `server.toml` and the `KUBIDM_BRANDING_*` variables.
//!
//! Only the shape is here. The server checks the values and reads the files when it starts and in
//! `kubidmd configtest`.

use serde::{de::Error, Deserialize, Deserializer};
use std::path::PathBuf;

/// The look of the web UI: one brand per installation. Every setting is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, clap::Args)]
#[serde(deny_unknown_fields)]
pub struct BrandingConfig {
    /// The name shown instead of the stored domain display name.
    #[clap(
        id = "branding_display_name",
        env = "KUBIDM_BRANDING_DISPLAY_NAME",
        global = true,
        help = "The name shown in the web UI"
    )]
    pub display_name: Option<String>,
    /// The image file shown instead of the stored domain image.
    #[clap(
        id = "branding_logo",
        env = "KUBIDM_BRANDING_LOGO",
        global = true,
        help = "The image file of the logo"
    )]
    pub logo: Option<PathBuf>,
    /// The image file of the logo in dark mode, the logo itself if unset.
    #[clap(
        id = "branding_logo_dark",
        env = "KUBIDM_BRANDING_LOGO_DARK",
        global = true,
        help = "The image file of the logo in dark mode"
    )]
    pub logo_dark: Option<PathBuf>,
    /// The image file of the icon in browser tabs and bookmarks.
    #[clap(
        id = "branding_favicon",
        env = "KUBIDM_BRANDING_FAVICON",
        global = true,
        help = "The image file of the browser tab icon"
    )]
    pub favicon: Option<PathBuf>,
    /// The colour of buttons, `#rrggbb`. The other colours derive from it if they are unset.
    #[clap(
        id = "branding_primary_color",
        env = "KUBIDM_BRANDING_PRIMARY_COLOR",
        global = true,
        help = "The colour of buttons (#rrggbb)"
    )]
    pub primary_color: Option<String>,
    #[clap(
        id = "branding_primary_color_dark",
        env = "KUBIDM_BRANDING_PRIMARY_COLOR_DARK",
        global = true,
        help = "The colour of buttons in dark mode (#rrggbb)"
    )]
    pub primary_color_dark: Option<String>,
    /// The colour behind the name and logo.
    #[clap(
        id = "branding_navbar_color",
        env = "KUBIDM_BRANDING_NAVBAR_COLOR",
        global = true,
        help = "The colour behind the name and logo (#rrggbb)"
    )]
    pub navbar_color: Option<String>,
    #[clap(
        id = "branding_navbar_color_dark",
        env = "KUBIDM_BRANDING_NAVBAR_COLOR_DARK",
        global = true,
        help = "The colour behind the name and logo in dark mode (#rrggbb)"
    )]
    pub navbar_color_dark: Option<String>,
    /// The colour of links, focus rings and checked inputs.
    #[clap(
        id = "branding_link_color",
        env = "KUBIDM_BRANDING_LINK_COLOR",
        global = true,
        help = "The colour of links and focus rings (#rrggbb)"
    )]
    pub link_color: Option<String>,
    #[clap(
        id = "branding_link_color_dark",
        env = "KUBIDM_BRANDING_LINK_COLOR_DARK",
        global = true,
        help = "The colour of links and focus rings in dark mode (#rrggbb)"
    )]
    pub link_color_dark: Option<String>,
    /// `auto` (follow the system of the user), `light` or `dark`.
    #[clap(
        id = "branding_color_mode",
        env = "KUBIDM_BRANDING_COLOR_MODE",
        global = true,
        help = "The colour mode: auto, light or dark"
    )]
    pub color_mode: Option<String>,
    /// One line of plain text above the sign-in form.
    #[clap(
        id = "branding_login_heading",
        env = "KUBIDM_BRANDING_LOGIN_HEADING",
        global = true,
        help = "One line of text above the sign-in form"
    )]
    pub login_heading: Option<String>,
    /// One line of plain text below the heading.
    #[clap(
        id = "branding_login_notice",
        env = "KUBIDM_BRANDING_LOGIN_NOTICE",
        global = true,
        help = "One line of text below the sign-in heading"
    )]
    pub login_notice: Option<String>,
    /// Links in the footer, https only.
    #[clap(
        id = "branding_support_url",
        env = "KUBIDM_BRANDING_SUPPORT_URL",
        global = true,
        help = "The support link in the footer (https)"
    )]
    pub support_url: Option<String>,
    #[clap(
        id = "branding_privacy_url",
        env = "KUBIDM_BRANDING_PRIVACY_URL",
        global = true,
        help = "The privacy policy link in the footer (https)"
    )]
    pub privacy_url: Option<String>,
    #[clap(
        id = "branding_terms_url",
        env = "KUBIDM_BRANDING_TERMS_URL",
        global = true,
        help = "The terms of use link in the footer (https)"
    )]
    pub terms_url: Option<String>,
    /// Reserved for the texts in other languages, `[branding.text.<language>]`.
    #[clap(skip)]
    #[serde(default, deserialize_with = "reserved")]
    pub text: (),
}

fn reserved<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(D::Error::custom(
        "branding.text is reserved for texts in other languages and not supported yet",
    ))
}

impl BrandingConfig {
    /// Every setting of `over` that is set replaces the one of `self`.
    pub fn override_with(&mut self, over: &BrandingConfig) {
        let BrandingConfig {
            display_name,
            logo,
            logo_dark,
            favicon,
            primary_color,
            primary_color_dark,
            navbar_color,
            navbar_color_dark,
            link_color,
            link_color_dark,
            color_mode,
            login_heading,
            login_notice,
            support_url,
            privacy_url,
            terms_url,
            text: (),
        } = over;
        fn set<T: Clone>(value: &mut Option<T>, over: &Option<T>) {
            if over.is_some() {
                value.clone_from(over);
            }
        }
        set(&mut self.display_name, display_name);
        set(&mut self.logo, logo);
        set(&mut self.logo_dark, logo_dark);
        set(&mut self.favicon, favicon);
        set(&mut self.primary_color, primary_color);
        set(&mut self.primary_color_dark, primary_color_dark);
        set(&mut self.navbar_color, navbar_color);
        set(&mut self.navbar_color_dark, navbar_color_dark);
        set(&mut self.link_color, link_color);
        set(&mut self.link_color_dark, link_color_dark);
        set(&mut self.color_mode, color_mode);
        set(&mut self.login_heading, login_heading);
        set(&mut self.login_notice, login_notice);
        set(&mut self.support_url, support_url);
        set(&mut self.privacy_url, privacy_url);
        set(&mut self.terms_url, terms_url);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::KubidmdCli;
    use clap::Parser;

    #[test]
    fn variables_override_the_file_one_by_one() {
        // clap reads the environment, which tests share: pass the values as clap would find them.
        let mut config = BrandingConfig {
            display_name: Some("File".to_string()),
            primary_color: Some("#111111".to_string()),
            logo: Some(PathBuf::from("/file.png")),
            ..Default::default()
        };
        config.override_with(&BrandingConfig {
            primary_color: Some("#222222".to_string()),
            favicon: Some(PathBuf::from("/env.png")),
            ..Default::default()
        });
        assert_eq!(
            config,
            BrandingConfig {
                display_name: Some("File".to_string()),
                primary_color: Some("#222222".to_string()),
                logo: Some(PathBuf::from("/file.png")),
                favicon: Some(PathBuf::from("/env.png")),
                ..Default::default()
            }
        );
    }

    /// Each setting has a variable, and the old prefix is adopted like for every other one.
    #[test]
    fn every_setting_has_a_variable() {
        let command = <KubidmdCli as clap::CommandFactory>::command();
        let variables: Vec<String> = command
            .get_arguments()
            .filter_map(|arg| arg.get_env())
            .filter_map(|env| env.to_str())
            .filter(|env| env.starts_with("KUBIDM_BRANDING_"))
            .map(str::to_string)
            .collect();
        assert_eq!(variables.len(), 16);
        assert!(variables.contains(&"KUBIDM_BRANDING_PRIMARY_COLOR_DARK".to_string()));
        assert!(KubidmdCli::try_parse_from(["kubidmd"]).is_ok());
    }
}
