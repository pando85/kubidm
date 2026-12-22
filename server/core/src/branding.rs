//! Kubidm: the deployment defaults of the branding settings, and how they combine with the
//! settings stored in the domain.
//!
//! The precedence, for every setting and image on its own, is:
//!
//! 1. the value stored in the domain entry (API, CLI), shared by all replicas;
//! 2. the default of this server: `KUBIDM_BRANDING_*`, then `[branding]` in `server.toml`;
//! 3. the built-in default.

use kubidm_proto::branding::{BrandingImage, BrandingInfo, BrandingSetting};
use kubidm_proto::cli::BrandingCli;
use kubidm_proto::internal::{ImageType, ImageValue};
use kubidmd_lib::idm::server::DomainInfoRead;
use kubidmd_lib::valueset::image::{ImageValueThings, MAX_FILE_SIZE};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

/// The `[branding]` section of `server.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct BrandingConfig {
    /// The file of the default logo.
    pub logo: Option<PathBuf>,
    /// The file of the default logo in dark mode.
    pub logo_dark: Option<PathBuf>,
    /// The file of the default favicon.
    pub favicon: Option<PathBuf>,
    /// The text settings. An unknown key is an error.
    #[serde(flatten)]
    pub settings: BTreeMap<BrandingSetting, String>,
}

impl BrandingConfig {
    /// The `KUBIDM_BRANDING_*` variables override the section, one setting at a time.
    pub(crate) fn add_cli_config(&mut self, cli: &BrandingCli) {
        for (setting, value) in cli.settings() {
            self.settings.insert(setting, value.to_string());
        }
        for (path, over) in [
            (&mut self.logo, &cli.branding_logo),
            (&mut self.logo_dark, &cli.branding_logo_dark),
            (&mut self.favicon, &cli.branding_favicon),
        ] {
            if over.is_some() {
                path.clone_from(over);
            }
        }
    }

    /// Check every text setting and bring it into its normal form. The image files are
    /// checked by [Self::load], when the server starts or its configuration is tested.
    pub(crate) fn validate(&mut self) -> Result<(), String> {
        for (setting, value) in self.settings.iter_mut() {
            *value = setting
                .validate(value)
                .map_err(|reason| format!("branding.{reason}"))?;
        }
        Ok(())
    }

    /// Read the image files, which must satisfy the limits of uploaded images.
    pub(crate) fn load(&self) -> Result<BrandingDefaults, String> {
        let mut images = BTreeMap::new();
        for (image, path) in [
            (BrandingImage::Logo, &self.logo),
            (BrandingImage::LogoDark, &self.logo_dark),
            (BrandingImage::Favicon, &self.favicon),
        ] {
            if let Some(path) = path {
                let value = read_image(path)
                    .map_err(|reason| format!("branding.{image}: {}: {reason}", path.display()))?;
                images.insert(image, value);
            }
        }
        Ok(BrandingDefaults {
            settings: self.settings.clone(),
            images,
        })
    }
}

fn read_image(path: &Path) -> Result<ImageValue, String> {
    let filetype = path
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(|ext| ImageType::try_from(ext.to_ascii_lowercase().as_str()).ok())
        .ok_or("the file extension must be png, jpg, gif, svg or webp")?;
    // Read at most one byte over the limit, which the validation then refuses.
    let mut contents = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(u64::from(MAX_FILE_SIZE) + 1)
                .read_to_end(&mut contents)
        })
        .map_err(|err| format!("unable to read the file: {err}"))?;
    let filename = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let image = ImageValue::new(filename, filetype, contents);
    image.validate_image().map_err(|err| err.to_string())?;
    Ok(image)
}

/// The validated defaults of this server.
#[derive(Debug, Default)]
pub(crate) struct BrandingDefaults {
    settings: BTreeMap<BrandingSetting, String>,
    images: BTreeMap<BrandingImage, ImageValue>,
}

/// The branding that applies to a request.
pub(crate) struct EffectiveBranding {
    domain_info: DomainInfoRead,
    defaults: Arc<BrandingDefaults>,
}

impl EffectiveBranding {
    pub(crate) fn new(domain_info: DomainInfoRead, defaults: Arc<BrandingDefaults>) -> Self {
        EffectiveBranding {
            domain_info,
            defaults,
        }
    }

    /// The value of `setting`, `None` when the built-in default is the style of the web UI
    /// itself or to show nothing.
    pub(crate) fn setting(&self, setting: BrandingSetting) -> Option<&str> {
        self.domain_info
            .branding()
            .setting(setting)
            .or_else(|| self.defaults.settings.get(&setting).map(String::as_str))
            .or_else(|| match setting {
                BrandingSetting::DisplayName => Some(self.domain_info.display_name()),
                BrandingSetting::ColorMode => Some("auto"),
                _ => None,
            })
    }

    /// The image that replaces the built-in one, if any.
    pub(crate) fn image(&self, image: BrandingImage) -> Option<&ImageValue> {
        match image {
            BrandingImage::Logo => self.domain_info.image(),
            _ => self.domain_info.branding().image(image),
        }
        .or_else(|| self.defaults.images.get(&image))
    }

    pub(crate) fn info(&self) -> BrandingInfo {
        BrandingInfo {
            settings: BrandingSetting::ALL
                .into_iter()
                .filter_map(|setting| {
                    self.setting(setting)
                        .map(|value| (setting, value.to_string()))
                })
                .collect(),
            images: BrandingImage::ALL
                .into_iter()
                .filter(|image| self.image(*image).is_some())
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#;

    #[test]
    fn section_is_strict() {
        let mut config: BrandingConfig = toml::from_str(
            "primary_color = \"#AABBCC\"\nsupport_url = \"https://help.example.com\"\nlogo = \"/branding/logo.svg\"\n",
        )
        .expect("must parse");
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(config.logo, Some(PathBuf::from("/branding/logo.svg")));
        assert_eq!(
            config.settings.get(&BrandingSetting::PrimaryColor),
            Some(&"#aabbcc".to_string())
        );

        // Unknown keys, such as a misspelt setting or a stylesheet, are refused.
        for unknown in ["primary_colour = \"#aabbcc\"", "custom_css = \"a{}\""] {
            assert!(
                toml::from_str::<BrandingConfig>(unknown).is_err(),
                "{unknown}"
            );
        }

        for (setting, value) in [
            (BrandingSetting::PrimaryColor, "red"),
            (BrandingSetting::LoginNotice, "<b>hi</b>"),
            (BrandingSetting::TermsUrl, "javascript:alert(1)"),
            (BrandingSetting::DisplayName, ""),
        ] {
            let mut config = BrandingConfig {
                settings: BTreeMap::from([(setting, value.to_string())]),
                ..Default::default()
            };
            let err = config.validate().expect_err("must be refused");
            assert!(err.starts_with(&format!("branding.{setting}: ")), "{err}");
        }
    }

    #[test]
    fn environment_overrides_the_section() {
        let mut config: BrandingConfig =
            toml::from_str("primary_color = \"#111111\"\naccent_color = \"#222222\"\nlogo = \"/a.png\"\nfavicon = \"/f.png\"\n")
                .expect("must parse");
        config.add_cli_config(&BrandingCli {
            branding_primary_color: Some("#333333".to_string()),
            branding_logo: Some(PathBuf::from("/b.png")),
            ..Default::default()
        });
        assert_eq!(
            config.settings,
            BTreeMap::from([
                (BrandingSetting::PrimaryColor, "#333333".to_string()),
                (BrandingSetting::AccentColor, "#222222".to_string()),
            ])
        );
        assert_eq!(config.logo, Some(PathBuf::from("/b.png")));
        assert_eq!(config.favicon, Some(PathBuf::from("/f.png")));
    }

    #[test]
    fn images_are_validated_like_uploads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |name: &str, contents: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, contents).expect("write");
            BrandingConfig {
                favicon: Some(path),
                ..Default::default()
            }
            .load()
        };

        let defaults = load("icon.SVG", SVG.as_bytes()).expect("must load");
        let icon = defaults
            .images
            .get(&BrandingImage::Favicon)
            .expect("favicon");
        assert_eq!(icon.filetype, ImageType::Svg);
        assert_eq!(icon.filename, "icon.SVG");

        assert!(load("icon.ico", b"x").is_err());
        assert!(load("icon", b"x").is_err());
        assert!(load("icon.png", SVG.as_bytes()).is_err());
        let large = vec![b' '; MAX_FILE_SIZE as usize + 1];
        let err = load("large.svg", &large).expect_err("must be refused");
        assert!(err.contains("maximum file size"), "{err}");

        let missing = BrandingConfig {
            logo: Some(dir.path().join("missing.png")),
            ..Default::default()
        };
        let err = missing.load().expect_err("must be refused");
        assert!(err.starts_with("branding.logo: "), "{err}");
    }
}
