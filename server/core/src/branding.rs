//! Kubidm: the look of the web UI, from the `[branding]` section of `server.toml` or
//! `KUBIDM_BRANDING_*`.
//!
//! An administrator writes these values, but they end up on pages that ask for passwords, so they
//! are handled like foreign input: each one is parsed into a type that can't hold anything else,
//! and only the files that are named are read, once, when the server starts.

use crate::config::ServerRole;
use image::ImageReader;
use kubidm_proto::branding::BrandingConfig;
use kubidm_proto::internal::{ImageType, ImageValue};
use kubidmd_lib::{idm::server::DomainInfoRead, valueset::image::ImageValueThings};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::{self, Write},
    fs::File,
    io::{Cursor, Read},
    path::Path,
};
use url::Url;

const MAX_NAME_CHARS: usize = 64;
const MAX_HEADING_CHARS: usize = 100;
const MAX_NOTICE_CHARS: usize = 500;
const MAX_URL_BYTES: usize = 2048;
/// The limit of the stored domain image.
const MAX_IMAGE_BYTES: u64 = 256 * 1024;

/// Where the files are served, below a name that contains a hash of the content.
pub(crate) const ASSET_PATH: &str = "/ui/branding";

const BLACK: Rgb = Rgb(0, 0, 0);
const WHITE: Rgb = Rgb(255, 255, 255);
// `--k-page` and `--k-surface` of static/theme.css, which colours have to stand out from.
const LIGHT_PAGE: [Rgb; 2] = [Rgb(0xf4, 0xf6, 0xf7), WHITE];
const DARK_PAGE: [Rgb; 2] = [Rgb(0x0f, 0x13, 0x15), Rgb(0x17, 0x1c, 0x1f)];

/// WCAG 2.2: 1.4.3 for text, 1.4.11 for the shape of a button.
const MIN_TEXT_CONTRAST: f64 = 4.5;
const MIN_FILL_CONTRAST: f64 = 3.0;
/// How dark the navbar of dark mode is, as contrast to white, when only the light one is set.
const DARK_NAVBAR_CONTRAST: f64 = 12.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }
}

impl Rgb {
    fn parse(value: &str) -> Result<Self, String> {
        let refused = || "must be a colour in the form #rrggbb".to_string();
        let hex = value
            .strip_prefix('#')
            .filter(|hex| hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(refused)?;
        let [_, r, g, b] = u32::from_str_radix(hex, 16)
            .map_err(|_| refused())?
            .to_be_bytes();
        Ok(Rgb(r, g, b))
    }

    /// Relative luminance as WCAG defines it.
    fn luminance(self) -> f64 {
        let linear = |channel: u8| {
            let c = f64::from(channel) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(self.0) + 0.7152 * linear(self.1) + 0.0722 * linear(self.2)
    }

    fn contrast(self, other: Rgb) -> f64 {
        let (a, b) = (self.luminance(), other.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// The lowest contrast to any of `others`.
    fn contrast_to_all(self, others: &[Rgb]) -> f64 {
        others
            .iter()
            .map(|other| self.contrast(*other))
            .fold(f64::INFINITY, f64::min)
    }

    /// Black or white, whichever is easier to read on this colour. The contrast is at least 4.58.
    fn text(self) -> Rgb {
        if self.contrast(WHITE) >= self.contrast(BLACK) {
            WHITE
        } else {
            BLACK
        }
    }

    fn mix(self, other: Rgb, percent: u16) -> Rgb {
        let channel = |a: u8, b: u8| {
            let sum = u16::from(a) * (100 - percent) + u16::from(b) * percent;
            u8::try_from((sum + 50) / 100).unwrap_or(u8::MAX)
        };
        Rgb(
            channel(self.0, other.0),
            channel(self.1, other.1),
            channel(self.2, other.2),
        )
    }

    /// This colour, moved towards `end` until it has the contrast `min` to all of `others`.
    fn until(self, end: Rgb, others: &[Rgb], min: f64) -> Rgb {
        (0..=100)
            .step_by(2)
            .map(|percent| self.mix(end, percent))
            .find(|colour| colour.contrast_to_all(others) >= min)
            .unwrap_or(end)
    }
}

/// The three colours of one mode. `None` keeps the built-in one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Palette {
    primary: Option<Rgb>,
    navbar: Option<Rgb>,
    link: Option<Rgb>,
}

impl Palette {
    /// Fills in what is not set: one colour is enough for a brand. A colour that is set is never
    /// changed.
    fn complete(light: Palette, dark: Palette) -> (Palette, Palette) {
        let on_light = |c: Rgb| c.until(BLACK, &LIGHT_PAGE, MIN_TEXT_CONTRAST);
        let on_dark = |c: Rgb| c.until(WHITE, &DARK_PAGE, MIN_TEXT_CONTRAST);

        let navbar = light.navbar.or(light.primary);
        let full_light = Palette {
            primary: light.primary,
            navbar,
            link: light.link.or(light.primary.map(on_light)),
        };
        let full_dark = Palette {
            primary: dark.primary.or(light.primary.map(on_dark)),
            navbar: dark
                .navbar
                .or(navbar.map(|c| c.until(BLACK, &[WHITE], DARK_NAVBAR_CONTRAST))),
            link: dark
                .link
                .or(light.link.or(dark.primary).or(light.primary).map(on_dark)),
        };
        (full_light, full_dark)
    }

    fn warnings(self, page: &[Rgb], suffix: &str, mode: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut check = |colour: Option<Rgb>, name: &str, min: f64, what: &str| {
            let Some(colour) = colour else { return };
            let contrast = colour.contrast_to_all(page);
            if contrast < min {
                warnings.push(format!(
                    "branding.{name}{suffix}: {colour} has a contrast of {contrast:.2}:1 to the \
                     page in {mode} mode, {what} need {min}:1"
                ));
            }
        };
        check(self.link, "link_color", MIN_TEXT_CONTRAST, "links");
        check(self.primary, "primary_color", MIN_FILL_CONTRAST, "buttons");
        warnings
    }

    /// The tokens of static/theme.css. Only colours that were parsed can get in here.
    fn declarations(self) -> String {
        let mut css = String::new();
        if let Some(primary) = self.primary {
            let text = primary.text();
            // Hover and pressed move away from the text, so its contrast only grows.
            let away = opposite(text);
            let _ = write!(
                css,
                "--k-primary:{primary};--k-on-primary:{text};\
                 --k-primary-hover:{};--k-primary-press:{};",
                primary.mix(away, 12),
                primary.mix(away, 22),
            );
        }
        if let Some(navbar) = self.navbar {
            let text = navbar.text();
            let _ = write!(
                css,
                "--k-navbar:{navbar};--k-on-navbar:{text};--k-navbar-deep:{};",
                navbar.mix(opposite(text), 20),
            );
        }
        if let Some(link) = self.link {
            let _ = write!(css, "--k-link:{link};");
        }
        css
    }
}

fn opposite(text: Rgb) -> Rgb {
    if text == WHITE {
        BLACK
    } else {
        WHITE
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ColorMode {
    #[default]
    Auto,
    Light,
    Dark,
}

impl ColorMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            _ => Err("must be auto, light or dark".to_string()),
        }
    }

    /// The mode that is forced on everyone, if any.
    pub(crate) fn forced(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Light => Some("light"),
            Self::Dark => Some("dark"),
        }
    }
}

/// A file that is served from memory.
#[derive(Debug, Clone)]
pub(crate) struct Asset {
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Picture {
    pub(crate) url: String,
    pub(crate) content_type: &'static str,
    pub(crate) wide: bool,
}

/// The checked settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct Branding {
    display_name: Option<String>,
    logo: Option<Picture>,
    logo_dark: Option<Picture>,
    favicon: Option<Picture>,
    stylesheet: Option<String>,
    /// The navbar in light and in dark mode, for the browser around the page.
    theme_colors: Option<(String, String)>,
    color_mode: ColorMode,
    login_heading: Option<String>,
    login_notice: Option<String>,
    support_url: Option<String>,
    privacy_url: Option<String>,
    terms_url: Option<String>,
    assets: BTreeMap<String, Asset>,
}

impl Branding {
    /// Checks every setting and reads the files. An error names the setting. The strings are
    /// warnings: colours that are hard to see.
    pub(crate) fn load(config: &BrandingConfig) -> Result<(Self, Vec<String>), String> {
        let mut assets = BTreeMap::new();
        let logo = picture(&mut assets, "logo", config.logo.as_deref())?;
        let logo_dark = picture(&mut assets, "logo_dark", config.logo_dark.as_deref())?;
        let favicon = picture(&mut assets, "favicon", config.favicon.as_deref())?;

        let light = Palette {
            primary: setting("primary_color", &config.primary_color, Rgb::parse)?,
            navbar: setting("navbar_color", &config.navbar_color, Rgb::parse)?,
            link: setting("link_color", &config.link_color, Rgb::parse)?,
        };
        let dark = Palette {
            primary: setting("primary_color_dark", &config.primary_color_dark, Rgb::parse)?,
            navbar: setting("navbar_color_dark", &config.navbar_color_dark, Rgb::parse)?,
            link: setting("link_color_dark", &config.link_color_dark, Rgb::parse)?,
        };
        let (light, dark) = Palette::complete(light, dark);
        let color_mode =
            setting("color_mode", &config.color_mode, ColorMode::parse)?.unwrap_or_default();

        let mut warnings = Vec::new();
        if color_mode != ColorMode::Dark {
            warnings.extend(light.warnings(&LIGHT_PAGE, "", "light"));
        }
        if color_mode != ColorMode::Light {
            warnings.extend(dark.warnings(&DARK_PAGE, "_dark", "dark"));
        }

        let stylesheet = stylesheet(light, dark, logo_dark.is_some())
            .map(|css| add_asset(&mut assets, "theme", "css", "text/css", css.into_bytes()));

        let name = |v: &str| text(v, MAX_NAME_CHARS);
        let heading = |v: &str| text(v, MAX_HEADING_CHARS);
        let notice = |v: &str| text(v, MAX_NOTICE_CHARS);
        let branding = Branding {
            display_name: setting("display_name", &config.display_name, name)?,
            logo,
            logo_dark,
            favicon,
            stylesheet,
            theme_colors: light
                .navbar
                .zip(dark.navbar)
                .map(|(light, dark)| (light.to_string(), dark.to_string())),
            color_mode,
            login_heading: setting("login_heading", &config.login_heading, heading)?,
            login_notice: setting("login_notice", &config.login_notice, notice)?,
            support_url: setting("support_url", &config.support_url, link)?,
            privacy_url: setting("privacy_url", &config.privacy_url, link)?,
            terms_url: setting("terms_url", &config.terms_url, link)?,
            assets,
        };
        Ok((branding, warnings))
    }

    pub(crate) fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.get(name)
    }

    /// Says which stored values the configuration hides.
    pub(crate) fn log_hidden(&self, domain_info: &DomainInfoRead, role: ServerRole) {
        if role == ServerRole::WriteReplicaNoUI {
            return;
        }
        for setting in self.hidden(
            domain_info.display_name(),
            &format!("Kubidm {}", domain_info.name()),
            domain_info.has_custom_image(),
        ) {
            info!("branding.{setting} is configured: the web UI does not show the stored one");
        }
    }

    fn hidden(&self, stored: &str, unset: &str, has_image: bool) -> Vec<&'static str> {
        let name = self
            .display_name
            .as_deref()
            .is_some_and(|name| name != stored && stored != unset);
        let mut hidden = Vec::new();
        if name {
            hidden.push("display_name");
        }
        if self.logo.is_some() && has_image {
            hidden.push("logo");
        }
        hidden
    }
}

/// What a page shows: the configuration, else the stored name and image, else the built-in look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Site {
    pub(crate) name: String,
    /// The configured name, below the icon of an installed web app.
    pub(crate) short_name: String,
    pub(crate) logo: String,
    /// Shown instead of `logo` in dark mode.
    pub(crate) logo_dark: Option<String>,
    /// Configured or stored, not the built-in one.
    pub(crate) has_own_logo: bool,
    /// At least twice as wide as high: such a logo carries the name already.
    pub(crate) logo_is_wide: bool,
    pub(crate) favicon: Option<Picture>,
    pub(crate) stylesheet: Option<String>,
    pub(crate) theme_colors: Option<(String, String)>,
    pub(crate) color_mode: ColorMode,
    pub(crate) login_heading: Option<String>,
    pub(crate) login_notice: Option<String>,
    pub(crate) support_url: Option<String>,
    pub(crate) privacy_url: Option<String>,
    pub(crate) terms_url: Option<String>,
}

impl Site {
    pub(crate) fn new(branding: &Branding, domain_info: &DomainInfoRead) -> Self {
        Self::from_parts(branding, domain_info.display_name(), domain_info.image())
    }

    pub(crate) fn from_parts(branding: &Branding, name: &str, image: Option<&ImageValue>) -> Self {
        let (logo, wide) = match (&branding.logo, image) {
            (Some(logo), _) => (logo.url.clone(), logo.wide),
            (None, Some(image)) => (
                "/ui/images/domain".to_string(),
                is_wide(&image.filetype, &image.contents),
            ),
            (None, None) => (
                format!(
                    "/pkg/img/logo-square.svg?v={}",
                    crate::https::cache_buster::get_cache_buster_key()
                ),
                false,
            ),
        };
        let dark = branding.logo_dark.as_ref();
        Site {
            name: branding
                .display_name
                .clone()
                .unwrap_or_else(|| name.to_string()),
            short_name: branding
                .display_name
                .clone()
                .unwrap_or_else(|| "Kubidm".to_string()),
            logo,
            has_own_logo: branding.logo.is_some() || image.is_some(),
            logo_dark: dark.map(|dark| dark.url.clone()),
            logo_is_wide: wide && dark.is_none_or(|dark| dark.wide),
            favicon: branding.favicon.clone(),
            stylesheet: branding.stylesheet.clone(),
            theme_colors: branding.theme_colors.clone(),
            color_mode: branding.color_mode,
            login_heading: branding.login_heading.clone(),
            login_notice: branding.login_notice.clone(),
            support_url: branding.support_url.clone(),
            privacy_url: branding.privacy_url.clone(),
            terms_url: branding.terms_url.clone(),
        }
    }

    pub(crate) fn has_links(&self) -> bool {
        self.support_url.is_some() || self.privacy_url.is_some() || self.terms_url.is_some()
    }
}

/// `parse` the value of a setting, if it has one. The error names the setting.
fn setting<T>(
    name: &str,
    value: &Option<String>,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<Option<T>, String> {
    value
        .as_deref()
        .map(parse)
        .transpose()
        .map_err(|reason| format!("branding.{name}: {reason}"))
}

/// One line of plain text. The templates escape it.
fn text(value: &str, max_chars: usize) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("must not be empty".to_string());
    }
    if value.chars().count() > max_chars {
        return Err(format!("must have at most {max_chars} characters"));
    }
    // Also the characters that reorder or hide the text around them.
    if value.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{feff}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}')
    }) {
        return Err("must be one line, without control or invisible characters".to_string());
    }
    Ok(value.to_string())
}

/// An absolute https link without credentials, as the URL parser writes it.
fn link(value: &str) -> Result<String, String> {
    // The parser drops or encodes these: refuse them instead of guessing what was meant.
    if value.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
    }) {
        return Err("must not contain spaces, quotes, backslashes, < or >".to_string());
    }
    let url = Url::parse(value).map_err(|err| format!("must be an https link: {err}"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err("must be an https link".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials".to_string());
    }
    let url = String::from(url);
    if url.len() > MAX_URL_BYTES {
        return Err(format!("must have at most {MAX_URL_BYTES} bytes"));
    }
    Ok(url)
}

fn stylesheet(light: Palette, dark: Palette, has_dark_logo: bool) -> Option<String> {
    let light = light.declarations();
    let mut dark = dark.declarations();
    if has_dark_logo {
        // The plate behind a logo is white in both modes, unless the logo was made for the dark.
        dark.push_str("--k-plate:var(--k-surface);");
    }
    let mut css = String::new();
    // The same specificity as in theme.css, so that override.css can still replace each value.
    if !light.is_empty() {
        let _ = writeln!(css, ":root,[data-bs-theme=\"light\"]{{{light}}}");
    }
    if !dark.is_empty() {
        let _ = writeln!(css, "[data-bs-theme=\"dark\"]{{{dark}}}");
    }
    (!css.is_empty()).then_some(css)
}

/// Returns the URL.
fn add_asset(
    assets: &mut BTreeMap<String, Asset>,
    name: &str,
    extension: &str,
    content_type: &'static str,
    body: Vec<u8>,
) -> String {
    let hash = hex::encode(Sha256::digest(&body));
    let hash = hash.get(..16).unwrap_or(&hash);
    let file = format!("{name}-{hash}.{extension}");
    let url = format!("{ASSET_PATH}/{file}");
    assets.insert(file, Asset { content_type, body });
    url
}

fn picture(
    assets: &mut BTreeMap<String, Asset>,
    name: &str,
    path: Option<&Path>,
) -> Result<Option<Picture>, String> {
    let Some(path) = path else { return Ok(None) };
    let (filetype, body) = read_image(path)
        .map_err(|reason| format!("branding.{name}: {}: {reason}", path.display()))?;
    let wide = is_wide(&filetype, &body);
    let (extension, content_type) = match filetype {
        ImageType::Png => ("png", "image/png"),
        ImageType::Jpg => ("jpg", "image/jpeg"),
        ImageType::Gif => ("gif", "image/gif"),
        ImageType::Svg => ("svg", "image/svg+xml"),
        ImageType::Webp => ("webp", "image/webp"),
    };
    let name = name.replace('_', "-");
    let url = add_asset(assets, &name, extension, content_type, body);
    Ok(Some(Picture {
        url,
        content_type,
        wide,
    }))
}

/// Reads an image under the limits of the stored domain image. The content decides on the type,
/// not the name of the file.
fn read_image(path: &Path) -> Result<(ImageType, Vec<u8>), String> {
    let unreadable = |err: std::io::Error| format!("can't read the file: {err}");
    // Checked before opening: opening a pipe would wait for ever.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err("is not a file".to_string());
    }
    let mut body = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut body))
        .map_err(unreadable)?;
    if u64::try_from(body.len()).is_ok_and(|len| len > MAX_IMAGE_BYTES) {
        return Err(format!("is larger than {} KiB", MAX_IMAGE_BYTES / 1024));
    }

    let filetype = match body.as_slice() {
        [0x89, b'P', b'N', b'G', ..] => ImageType::Png,
        [0xff, 0xd8, 0xff, ..] => ImageType::Jpg,
        [b'G', b'I', b'F', b'8', ..] => ImageType::Gif,
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => ImageType::Webp,
        _ if svg_root(&body).is_some() => ImageType::Svg,
        _ => return Err("is not a PNG, JPEG, GIF, WebP or SVG image".to_string()),
    };
    let image = ImageValue::new(String::new(), filetype, body);
    image.validate_image().map_err(|err| err.to_string())?;
    Ok((image.filetype, image.contents))
}

/// Whether an image is at least twice as wide as high.
fn is_wide(filetype: &ImageType, body: &[u8]) -> bool {
    let size = match filetype {
        ImageType::Svg => svg_root(body).and_then(svg_size),
        // Width and height are the first fields of a PNG, at a fixed place.
        ImageType::Png => match body.get(16..24) {
            Some([a, b, c, d, e, f, g, h]) => Some((
                f64::from(u32::from_be_bytes([*a, *b, *c, *d])),
                f64::from(u32::from_be_bytes([*e, *f, *g, *h])),
            )),
            _ => None,
        },
        ImageType::Jpg | ImageType::Gif | ImageType::Webp => ImageReader::new(Cursor::new(body))
            .with_guessed_format()
            .ok()
            .and_then(|reader| reader.into_dimensions().ok())
            .map(|(width, height)| (f64::from(width), f64::from(height))),
    };
    size.is_some_and(|(width, height)| height > 0.0 && width >= 2.0 * height)
}

/// The attributes of the outermost element, if that is `<svg>`.
fn svg_root(body: &[u8]) -> Option<&str> {
    let mut rest = std::str::from_utf8(body)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim_start();
    // What may stand before it: the XML declaration, comments and a document type.
    loop {
        let end = if rest.starts_with("<?") {
            "?>"
        } else if rest.starts_with("<!--") {
            "-->"
        } else if rest.starts_with("<!DOCTYPE") {
            // With entities it goes on until the closing bracket.
            match (rest.find('['), rest.find('>')) {
                (Some(bracket), Some(close)) if bracket < close => "]>",
                _ => ">",
            }
        } else {
            break;
        };
        rest = rest.split_once(end)?.1.trim_start();
    }
    let root = rest.strip_prefix("<svg")?;
    root.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .then(|| root.split_once('>'))
        .flatten()
        .map(|(attributes, _)| attributes)
}

fn svg_size(root: &str) -> Option<(f64, f64)> {
    let attribute = |name: &str| {
        let mut rest = root;
        while let Some((before, after)) = rest.split_once('=') {
            let after = after.trim_start();
            let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (value, next) = after.get(1..)?.split_once(quote)?;
            if before.trim() == name {
                return Some(value);
            }
            rest = next;
        }
        None
    };
    // A percentage says nothing about the shape.
    let length = |name: &str| {
        let value = attribute(name)?.trim();
        value.strip_suffix("px").unwrap_or(value).parse().ok()
    };
    length("width").zip(length("height")).or_else(|| {
        let mut numbers = attribute("viewBox")?
            .split([' ', ',', '\n', '\t'])
            .filter(|number| !number.is_empty())
            .map(|number| number.parse::<f64>().ok());
        let (_, _) = (numbers.next()??, numbers.next()??);
        Some((numbers.next()??, numbers.next()??))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"/>"#;
    const WIDE_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 64"></svg>"#;

    fn load(set: impl FnOnce(&mut BrandingConfig)) -> Result<(Branding, Vec<String>), String> {
        let mut config = BrandingConfig::default();
        set(&mut config);
        Branding::load(&config)
    }

    fn css(branding: &Branding) -> String {
        let url = branding.stylesheet.as_ref().expect("a stylesheet");
        let name = url.strip_prefix("/ui/branding/").expect("our own path");
        let asset = branding.asset(name).expect("it is served");
        assert_eq!(asset.content_type, "text/css");
        String::from_utf8(asset.body.clone()).expect("text")
    }

    #[test]
    fn nothing_set_changes_nothing() {
        let (branding, warnings) = load(|_| ()).expect("must load");
        assert!(warnings.is_empty());
        assert!(branding.assets.is_empty());
        let site = Site::from_parts(&branding, "Kubidm idm.example.com", None);
        assert_eq!(site.name, "Kubidm idm.example.com");
        assert!(site.logo.starts_with("/pkg/img/logo-square.svg"));
        assert_eq!(site.stylesheet, None);
        assert_eq!(site.theme_colors, None);
        assert_eq!(site.color_mode.forced(), None);
        assert!(!site.has_links() && !site.logo_is_wide);
    }

    #[test]
    fn colours_are_strict() {
        assert_eq!(Rgb::parse("#1A2b3C"), Ok(Rgb(0x1a, 0x2b, 0x3c)));
        for bad in [
            "",
            "#fff",
            "#1234567",
            "#12345g",
            "#+12345",
            "123456",
            "red",
            " #123456",
            "#123456\n",
            "#123456;}body{display:none",
            "rgb(0,0,0)",
            "url(https://evil.example.com)",
            "var(--x)",
            "#１２３４５６",
            "</style><script>alert(1)</script>",
        ] {
            assert!(Rgb::parse(bad).is_err(), "{bad:?}");
            let err = load(|c| c.link_color_dark = Some(bad.to_string())).expect_err(bad);
            assert!(err.starts_with("branding.link_color_dark: "), "{err}");
        }
    }

    #[test]
    fn contrast_is_the_one_of_wcag() {
        assert!((BLACK.contrast(WHITE) - 21.0).abs() < 0.001);
        // Known values of the WebAIM checker.
        assert!((Rgb(0x77, 0x77, 0x77).contrast(WHITE) - 4.48).abs() < 0.005);
        assert!((Rgb(0, 0, 0xff).contrast(WHITE) - 8.59).abs() < 0.005);
    }

    /// Whatever the colour: the text on it is readable, also when hovered or pressed, and derived
    /// colours never give a warning.
    #[test]
    fn text_is_readable_on_every_colour() {
        let steps = [0u8, 40, 80, 118, 119, 128, 160, 200, 255];
        for r in steps {
            for g in steps {
                for b in steps {
                    let colour = Rgb(r, g, b);
                    let text = colour.text();
                    for percent in [0, 12, 20, 22] {
                        let fill = colour.mix(opposite(text), percent);
                        assert!(fill.contrast(text) >= 4.5, "{colour} {percent}");
                    }
                    let brand = Palette {
                        primary: Some(colour),
                        ..Default::default()
                    };
                    let (light, dark) = Palette::complete(brand, Palette::default());
                    assert_eq!(light.primary, Some(colour));
                    assert!(dark.warnings(&DARK_PAGE, "", "").is_empty(), "{colour}");
                    let link = light.link.expect("derived");
                    assert!(link.contrast_to_all(&LIGHT_PAGE) >= 4.5, "{colour}");
                }
            }
        }
    }

    #[test]
    fn the_pages_are_the_ones_of_the_theme() {
        let theme = include_str!("../static/theme.css");
        let (light, dark) = theme
            .split_once("[data-bs-theme=\"dark\"] {")
            .expect("both modes");
        for (tokens, [page, surface]) in [(light, LIGHT_PAGE), (dark, DARK_PAGE)] {
            let surface = if surface == WHITE {
                "#fff".to_string()
            } else {
                surface.to_string()
            };
            assert!(tokens.contains(&format!("--k-page: {page};")));
            assert!(tokens.contains(&format!("--k-surface: {surface};")));
        }
    }

    #[test]
    fn stylesheet_has_the_colours_that_are_set() {
        let (branding, warnings) = load(|c| {
            c.primary_color = Some("#FFC21A".to_string());
            c.navbar_color_dark = Some("#3d2f08".to_string());
        })
        .expect("must load");
        let css = css(&branding);
        let (light, dark) = css.split_once('\n').expect("two rules");
        // Black on yellow, and the navbar of light mode follows the primary colour.
        assert!(light.starts_with(
            ":root,[data-bs-theme=\"light\"]{--k-primary:#ffc21a;--k-on-primary:#000000;"
        ));
        assert!(light.contains("--k-navbar:#ffc21a;--k-on-navbar:#000000;--k-navbar-deep:#ffce48;"));
        assert!(dark.contains("--k-navbar:#3d2f08;--k-on-navbar:#ffffff;--k-navbar-deep:#312606;"));
        assert_eq!(
            branding.theme_colors,
            Some(("#ffc21a".to_string(), "#3d2f08".to_string()))
        );
        // The yellow button is hard to see on a light page.
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("branding.primary_color: #ffc21a has a contrast of 1."));

        // Without a primary colour, the built-in one stays.
        let (branding, _) =
            load(|c| c.link_color = Some("#7d5200".to_string())).expect("must load");
        let css = super::tests::css(&branding);
        assert!(css.contains("{--k-link:#7d5200;}"), "{css}");
        assert!(!css.contains("--k-primary") && !css.contains("--k-navbar"));
    }

    #[test]
    fn weak_colours_warn_in_the_modes_that_are_used() {
        let weak = |mode: Option<&str>| {
            load(|c| {
                c.link_color = Some("#aaaaaa".to_string());
                c.link_color_dark = Some("#333333".to_string());
                c.primary_color_dark = Some("#222222".to_string());
                c.color_mode = mode.map(str::to_string);
            })
            .expect("must load")
            .1
        };
        let all = weak(None);
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].starts_with("branding.link_color: #aaaaaa"));
        assert!(all[1].starts_with("branding.link_color_dark: #333333"));
        assert!(all[2].starts_with("branding.primary_color_dark: #222222"));
        assert_eq!(weak(Some("light")), all[..1]);
        assert_eq!(weak(Some("dark")), all[1..]);
        let err = load(|c| c.color_mode = Some("Dark".to_string())).expect_err("must fail");
        assert_eq!(err, "branding.color_mode: must be auto, light or dark");
    }

    #[test]
    fn texts_are_one_bounded_line() {
        let (branding, _) = load(|c| {
            c.display_name = Some(" École <b> & Co 🦀 ".to_string());
            c.login_heading = Some("é".repeat(100));
            c.login_notice = Some("a".repeat(500));
        })
        .expect("must load");
        assert_eq!(branding.display_name.as_deref(), Some("École <b> & Co 🦀"));

        for bad in [
            "",
            "  ",
            "a\nb",
            "a\tb",
            "a\u{0}b",
            "a\u{202e}b",
            "a\u{200b}b",
        ] {
            let err = load(|c| c.login_notice = Some(bad.to_string())).expect_err(bad);
            assert!(err.starts_with("branding.login_notice: must "), "{err}");
        }
        assert!(load(|c| c.display_name = Some("a".repeat(65))).is_err());
        assert!(load(|c| c.login_heading = Some("a".repeat(101))).is_err());
        assert!(load(|c| c.login_notice = Some("a".repeat(501))).is_err());
    }

    #[test]
    fn links_are_https_only() {
        assert_eq!(
            link("HTTPS://Help.Example.com/a?b=c&d=e#f"),
            Ok("https://help.example.com/a?b=c&d=e#f".to_string())
        );
        for bad in [
            "",
            "/support",
            "//evil.example.com",
            "http://help.example.com",
            "mailto:help@example.com",
            "javascript:alert(1)",
            "java\nscript:alert(1)",
            " https://help.example.com",
            "data:text/html,<script>alert(1)</script>",
            "https://",
            "https://user:pass@example.com",
            "https://example.com/\" onclick=\"alert(1)",
            "https:\\\\example.com",
        ] {
            let err = load(|c| c.terms_url = Some(bad.to_string())).expect_err(bad);
            assert!(err.starts_with("branding.terms_url: must "), "{err}");
        }
        assert!(link(&format!("https://example.com/{}", "é".repeat(1000))).is_err());
    }

    fn load_logo(name: &str, body: &[u8]) -> Result<Branding, String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write");
        load(|c| c.logo = Some(path)).map(|(branding, _)| branding)
    }

    #[test]
    fn the_content_of_a_file_decides_on_its_type() {
        let png = include_bytes!("../static/img/logo-32.png");
        // The name lies, or says nothing: ConfigMap keys do not need an extension.
        for (name, body, extension, content_type) in [
            ("logo.svg", &png[..], ".png", "image/png"),
            ("logo", SVG.as_bytes(), ".svg", "image/svg+xml"),
        ] {
            let branding = load_logo(name, body).expect(name);
            let logo = branding.logo.as_ref().expect("a logo");
            assert_eq!(logo.content_type, content_type);
            assert!(logo.url.starts_with("/ui/branding/logo-") && logo.url.ends_with(extension));
            let file = logo.url.rsplit('/').next().expect("a file");
            let asset = branding.asset(file).expect("it is served");
            assert_eq!((asset.content_type, &asset.body[..]), (content_type, body));
        }

        for (body, expected) in [
            (&b""[..], "is not a PNG"),
            (b"<html><svg/></html>", "is not a PNG"),
            (b"<svgx/>", "is not a PNG"),
            (b"#!/bin/sh", "is not a PNG"),
            (b"MZ\x90\x00", "is not a PNG"),
            (&png[..200], "logo"),
            (&[b' '; 256 * 1024 + 1], "is larger than 256 KiB"),
        ] {
            let err = load_logo("logo.png", body).expect_err("must be refused");
            assert!(err.starts_with("branding.logo: "), "{err}");
            assert!(err.contains(expected), "{err}");
        }
    }

    #[test]
    fn only_readable_files_are_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        for path in [dir.path().to_path_buf(), dir.path().join("missing")] {
            let err = load(|c| c.favicon = Some(path)).expect_err("must be refused");
            assert!(err.starts_with("branding.favicon: /"), "{err}");
        }
        assert!(load(|c| c.favicon = Some(PathBuf::from("/dev/zero")))
            .expect_err("must be refused")
            .ends_with("is not a file"));
    }

    #[test]
    fn shape_of_a_logo() {
        let wide = |svg: &str| is_wide(&ImageType::Svg, svg.as_bytes());
        assert!(!wide(SVG));
        assert!(wide(WIDE_SVG));
        assert!(wide("<svg viewBox='0,0,20,10'/>"));
        assert!(wide(
            "\u{feff}<?xml version=\"1.0\"?>\n<!-- a > b -->\n<!DOCTYPE svg PUBLIC \"x\" \"y\">\
             <svg data-x=\"viewBox=0 0 1 1\" width=\"400px\" height=\"100\" viewBox=\"0 0 1 1\">"
        ));
        assert!(wide(
            "<!DOCTYPE svg [ <!ENTITY a \"b>\"> ]><svg viewBox=\"0 0 30 10\"/>"
        ));
        assert!(!wide(
            "<svg width=\"100%\" height=\"100%\" viewBox=\"0 0 1 1\"/>"
        ));
        assert!(!wide("<svg/>") && !wide("<svg viewBox=\"0 0 9 0\"/>") && !wide("<svg width"));

        let square = include_bytes!("../static/img/logo-32.png");
        assert!(!is_wide(&ImageType::Png, square));
        let mut png = square.to_vec();
        png[19] = 200;
        assert!(is_wide(&ImageType::Png, &png));
        assert!(!is_wide(&ImageType::Png, b""));
        for (filetype, format) in [
            (ImageType::Gif, image::ImageFormat::Gif),
            (ImageType::Jpg, image::ImageFormat::Jpeg),
            (ImageType::Webp, image::ImageFormat::WebP),
        ] {
            for (width, expected) in [(40, true), (39, false)] {
                let mut file = Cursor::new(Vec::new());
                image::DynamicImage::new_rgb8(width, 20)
                    .write_to(&mut file, format)
                    .expect("must encode");
                assert_eq!(is_wide(&filetype, file.get_ref()), expected);
            }
        }
    }

    #[test]
    fn configuration_wins_over_the_stored_values() {
        let stored = ImageValue::new("x".to_string(), ImageType::Svg, WIDE_SVG.into());
        let nothing = Branding::default();
        let site = Site::from_parts(&nothing, "Stored", Some(&stored));
        assert_eq!(
            (site.name.as_str(), site.logo.as_str(), site.logo_is_wide),
            ("Stored", "/ui/images/domain", true)
        );
        assert!(nothing.hidden("Stored", "Kubidm x", true).is_empty());

        let mut branding = load_logo("logo", SVG.as_bytes()).expect("must load");
        branding.display_name = Some("Configured".to_string());
        let site = Site::from_parts(&branding, "Stored", Some(&stored));
        assert_eq!(site.name, "Configured");
        assert!(site.logo.starts_with("/ui/branding/logo-") && !site.logo_is_wide);
        assert_eq!(
            branding.hidden("Stored", "Kubidm x", true),
            ["display_name", "logo"]
        );
        // Nothing is hidden when nothing else was stored.
        assert!(branding.hidden("Kubidm x", "Kubidm x", false).is_empty());
        assert!(branding.hidden("Configured", "Kubidm x", false).is_empty());
    }

    #[test]
    fn dark_logo_gets_a_dark_plate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("dark");
        std::fs::write(&path, SVG).expect("write");
        let (branding, _) = load(|c| c.logo_dark = Some(path)).expect("must load");
        assert_eq!(
            css(&branding),
            "[data-bs-theme=\"dark\"]{--k-plate:var(--k-surface);}\n"
        );
        let stored = ImageValue::new("x".to_string(), ImageType::Svg, WIDE_SVG.into());
        let site = Site::from_parts(&branding, "Stored", Some(&stored));
        assert!(site.logo_dark.is_some());
        // One of the two is not wide, so the name has to be shown.
        assert!(!site.logo_is_wide);
    }
}
