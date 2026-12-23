use super::guide_texts::{self as texts, Moment, Text, Visit};
use askama::Template;
use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuidedUiMode {
    Off,
    Subtle,
    Full,
}

impl GuidedUiMode {
    fn from_setting(value: Option<&str>) -> Self {
        value.map_or(Self::Full, Self::from_value)
    }

    fn from_value(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" | "full" => Self::Full,
            "subtle" => Self::Subtle,
            "0" | "false" | "no" | "off" | "" => Self::Off,
            _ => Self::Off,
        }
    }
}

/// The setting for everybody. On unless it says otherwise; a value nobody knows turns it off.
pub(crate) fn guided_ui_mode() -> GuidedUiMode {
    GuidedUiMode::from_setting(std::env::var("KUBIDM_GUIDED_UI").ok().as_deref())
}

/// What the guide needs to know about a request. Only the pages with a guide have it, from the layers
/// in `guide_choice.rs`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Visitor {
    /// They did not turn it off.
    pub(super) wants_tips: bool,
    /// They change credentials with a reset link, and not those of the person who is signed in.
    pub(super) is_reset_link: bool,
    /// Who is signed in, unless this is a reset link.
    pub(super) account: Option<Uuid>,
}

tokio::task_local! {
    // Like the brand in branding.rs: not a field of each view, since every step needs it.
    pub(super) static VISITOR: Visitor;
}

fn visitor() -> Option<Visitor> {
    VISITOR
        .try_with(|visitor| *visitor)
        .ok()
        .filter(|_| guided_ui_mode() != GuidedUiMode::Off)
}

/// Can the page that is being rendered have a guide? If this person wants it is another question.
pub(crate) fn guided_ui_possible() -> bool {
    visitor().is_some()
}

/// Is there a guide on the page that is being rendered?
pub(crate) fn guided_ui_enabled() -> bool {
    visitor().is_some_and(|visitor| visitor.wants_tips)
}

/// Does the page need the Rive player for the mascot? Only when it is asked for: there is no
/// `kubidm-guide.riv`, and the player is 1.3 MB. `auto` has the crab made of parts, see
/// [guide_crab_possible].
pub(crate) fn guided_ui_animated() -> bool {
    guided_ui_enabled() && guided_motion_mode() == GuidedMotionMode::Full
}

fn crab_goes_with(ui: GuidedUiMode, motion: GuidedMotionMode) -> bool {
    ui == GuidedUiMode::Full && motion == GuidedMotionMode::Auto
}

/// Do the settings of the server let the crab move about on the page?
fn crab_is_on() -> bool {
    crab_goes_with(guided_ui_mode(), guided_motion_mode())
}

/// Can the crab move about on the page that is being rendered, and say the messages in a bubble? If
/// it can't, or if its files don't load, the message stands in the page with the still picture.
pub(crate) fn guide_crab_possible() -> bool {
    guided_ui_possible() && crab_is_on()
}

/// The crab for the page that is being rendered, as a `<template>`: a script puts it on the page.
#[derive(Template)]
#[template(path = "guide/crab.html")]
pub(crate) struct CrabView {
    /// For whom the browser remembers which messages were seen. Empty behind a reset link: the next
    /// link in this browser can be for somebody else, and then nothing is remembered.
    key: String,
}

impl CrabView {
    fn new(account: Option<Uuid>) -> Self {
        // Only so that what is kept in the browser does not name the account. It is no secret: whoever
        // knows the ID of an account and can look into this browser can find out that it was used here.
        // The server has no key that all replicas share for this, and the memory should not get lost
        // when another one answers.
        let key = account.map(|account| {
            let hash = Sha256::new_with_prefix(b"kubidm-guide-crab")
                .chain_update(account.as_bytes())
                .finalize();
            hex::encode(hash).chars().take(16).collect()
        });
        CrabView {
            key: key.unwrap_or_default(),
        }
    }
}

pub(crate) fn crab() -> Option<CrabView> {
    visitor()
        .filter(|_| guide_crab_possible())
        .map(|visitor| CrabView::new(visitor.account))
}

pub(crate) fn is_reset_link() -> bool {
    visitor().is_some_and(|visitor| visitor.is_reset_link)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuidedMotionMode {
    Auto,
    Full,
    Reduced,
    Static,
}

impl GuidedMotionMode {
    fn from_value(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "full" => Self::Full,
            "reduced" => Self::Reduced,
            "static" => Self::Static,
            "auto" | "" => Self::Auto,
            _ => Self::Auto,
        }
    }
}

impl fmt::Display for GuidedMotionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Full => "full",
            Self::Reduced => "reduced",
            Self::Static => "static",
        })
    }
}

pub(crate) fn guided_motion_mode() -> GuidedMotionMode {
    std::env::var("KUBIDM_GUIDED_MOTION")
        .ok()
        .map(|value| GuidedMotionMode::from_value(&value))
        .unwrap_or(GuidedMotionMode::Auto)
}

/// One message of the guide, with the crab beside it. See [texts] for the words.
#[derive(Template)]
#[template(path = "guide/tip.html")]
pub(crate) struct TipView {
    moment: Moment,
    text: Text,
    mode: &'static str,
    is_reset_link: bool,
    /// Move the focus here: the person asked for the message, with "Undo".
    focus: bool,
    /// For the crab that moves about on the page, if there is one.
    visit: Option<Visit>,
}

/// What the guide says at this moment, if it says anything.
pub(crate) fn tip(moment: Moment) -> Option<TipView> {
    tip_after(moment, false)
}

/// The same, on a page that may say that something went well.
pub(crate) fn tip_after(moment: Moment, success: bool) -> Option<TipView> {
    let visitor = visitor().filter(|visitor| visitor.wants_tips)?;
    let mut tip = view_tip(moment, visitor.is_reset_link, false)?;
    tip.visit = tip.visit.map(|_| moment.visit(success));
    Some(tip)
}

/// The same for somebody who just turned the guide on.
pub(super) fn view_tip(moment: Moment, is_reset_link: bool, focus: bool) -> Option<TipView> {
    let mode = match guided_ui_mode() {
        GuidedUiMode::Full => "full",
        GuidedUiMode::Subtle if moment.is_in_subtle() => "subtle",
        GuidedUiMode::Subtle | GuidedUiMode::Off => return None,
    };
    Some(TipView {
        moment,
        text: moment.text(),
        mode,
        is_reset_link,
        focus,
        // Also in the answer to "Undo", which is not a page and has no [Visitor].
        visit: crab_is_on().then(|| moment.visit(false)),
    })
}

/// In place of the message that was turned off, with the way back.
#[derive(Template)]
#[template(path = "guide/tips_off.html")]
pub(super) struct TipsOffView {
    moment: Moment,
    is_reset_link: bool,
}

impl TipsOffView {
    pub(super) fn new(moment: Moment, is_reset_link: bool) -> Self {
        TipsOffView {
            moment,
            is_reset_link,
        }
    }
}

/// The switch in the profile.
#[derive(Template)]
#[template(path = "guide/tips_switch.html")]
pub(crate) struct TipsSwitchView {
    /// What the page explains, if the guide is on.
    moment: Moment,
    on: bool,
    /// It changes together with something else on the page, wherever it stands.
    out_of_band: bool,
}

impl TipsSwitchView {
    pub(super) fn new(moment: Moment, on: bool, out_of_band: bool) -> Self {
        TipsSwitchView {
            moment,
            on,
            out_of_band,
        }
    }
}

/// The switch for the page that is being rendered, unless the guide is off for everybody.
pub(crate) fn switch(moment: Moment) -> Option<TipsSwitchView> {
    visitor().map(|visitor| TipsSwitchView::new(moment, visitor.wants_tips, false))
}

// These typed Askama primitives are the shared component API for subsequent
// route adoption. The v1 keeps them compiled and render-tested even where a
// legacy route still uses equivalent inline markup.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuideDialogVariant {
    Orient,
    Teach,
    Suggest,
    Celebrate,
}

#[allow(dead_code)]
impl fmt::Display for GuideDialogVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Orient => "orient",
            Self::Teach => "teach",
            Self::Suggest => "suggest",
            Self::Celebrate => "celebrate",
        })
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuideRecommendation {
    None,
    Required,
    Recommended,
    WorksOk,
    Optional,
}

#[allow(dead_code)]
impl GuideRecommendation {
    fn label(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Required => "Required",
            Self::Recommended => "Recommended",
            Self::WorksOk => "Works OK",
            Self::Optional => "Optional",
        }
    }
}

#[allow(dead_code)]
impl fmt::Display for GuideRecommendation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Required => "required",
            Self::Recommended => "recommended",
            Self::WorksOk => "works_ok",
            Self::Optional => "optional",
        })
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuideSeverity {
    Neutral,
    Positive,
    Caution,
    Critical,
}

#[allow(dead_code)]
impl GuideSeverity {
    fn is_alert(self) -> bool {
        matches!(self, Self::Caution | Self::Critical)
    }
}

#[allow(dead_code)]
impl fmt::Display for GuideSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Neutral => "neutral",
            Self::Positive => "positive",
            Self::Caution => "caution",
            Self::Critical => "critical",
        })
    }
}

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "guide/crab_dialog.html")]
pub(crate) struct CrabDialogView {
    variant: GuideDialogVariant,
    title: Option<String>,
    text: String,
}

#[allow(dead_code)]
impl CrabDialogView {
    pub(crate) fn new(
        variant: GuideDialogVariant,
        title: Option<impl Into<String>>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            variant,
            title: title.map(Into::into),
            text: text.into(),
        }
    }
}

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "guide/recommendation_option.html")]
pub(crate) struct RecommendationOptionView {
    recommendation: String,
    recommendation_label: &'static str,
    title: String,
    reason: String,
    disabled: bool,
}

#[allow(dead_code)]
impl RecommendationOptionView {
    pub(crate) fn new(
        recommendation: GuideRecommendation,
        title: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            recommendation: recommendation.to_string(),
            recommendation_label: recommendation.label(),
            title: title.into(),
            reason: reason.into(),
            disabled: false,
        }
    }

    pub(crate) fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "guide/security_notice.html")]
pub(crate) struct SecurityNoticeView {
    severity: String,
    is_alert: bool,
    title: Option<String>,
    text: String,
}

#[allow(dead_code)]
impl SecurityNoticeView {
    pub(crate) fn new(
        severity: GuideSeverity,
        title: Option<impl Into<String>>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            severity: severity.to_string(),
            is_alert: severity.is_alert(),
            title: title.map(Into::into),
            text: text.into(),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct JourneyProgressItem {
    label: String,
    detail: Option<String>,
    complete: bool,
}

#[allow(dead_code)]
impl JourneyProgressItem {
    pub(crate) fn new(
        label: impl Into<String>,
        detail: Option<impl Into<String>>,
        complete: bool,
    ) -> Self {
        Self {
            label: label.into(),
            detail: detail.map(Into::into),
            complete,
        }
    }
}

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "guide/journey_progress.html")]
pub(crate) struct JourneyProgressView {
    items: Vec<JourneyProgressItem>,
}

#[allow(dead_code)]
impl JourneyProgressView {
    pub(crate) fn new(items: Vec<JourneyProgressItem>) -> Self {
        Self { items }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guide_mode_parser_is_backward_compatible_and_bounded() {
        assert_eq!(GuidedUiMode::from_value("1"), GuidedUiMode::Full);
        assert_eq!(GuidedUiMode::from_value("TRUE"), GuidedUiMode::Full);
        assert_eq!(GuidedUiMode::from_value("full"), GuidedUiMode::Full);
        assert_eq!(GuidedUiMode::from_value("subtle"), GuidedUiMode::Subtle);
        assert_eq!(GuidedUiMode::from_value("off"), GuidedUiMode::Off);
        assert_eq!(GuidedUiMode::from_value("unexpected"), GuidedUiMode::Off);
        assert_eq!(GuidedUiMode::from_setting(None), GuidedUiMode::Full);
        assert_eq!(GuidedUiMode::from_setting(Some("")), GuidedUiMode::Off);
        assert_eq!(GuidedUiMode::from_setting(Some("off")), GuidedUiMode::Off);
    }

    #[test]
    fn motion_mode_parser_is_bounded_and_safe_by_default() {
        assert_eq!(GuidedMotionMode::from_value("full"), GuidedMotionMode::Full);
        assert_eq!(
            GuidedMotionMode::from_value("REDUCED"),
            GuidedMotionMode::Reduced
        );
        assert_eq!(
            GuidedMotionMode::from_value("static"),
            GuidedMotionMode::Static
        );
        assert_eq!(GuidedMotionMode::from_value("auto"), GuidedMotionMode::Auto);
        assert_eq!(
            GuidedMotionMode::from_value("unexpected"),
            GuidedMotionMode::Auto
        );
    }

    #[test]
    fn the_crab_moves_unless_a_setting_says_otherwise() {
        for (ui, motion, moves) in [
            (None, "", true),
            (None, "auto", true),
            (None, "unexpected", true),
            (Some("full"), "auto", true),
            // The Rive player, for development.
            (None, "full", false),
            (None, "reduced", false),
            (None, "static", false),
            (Some("subtle"), "auto", false),
            (Some("off"), "auto", false),
        ] {
            assert_eq!(
                crab_goes_with(
                    GuidedUiMode::from_setting(ui),
                    GuidedMotionMode::from_value(motion)
                ),
                moves,
                "{ui:?} {motion}"
            );
        }
    }

    fn render_tip(moment: Moment, visit: Option<Visit>) -> String {
        TipView {
            moment,
            text: moment.text(),
            mode: "full",
            is_reset_link: false,
            focus: false,
            visit,
        }
        .render()
        .expect("tip should render")
    }

    #[test]
    fn a_message_says_what_the_crab_needs_to_know() {
        for moment in Moment::ALL {
            let still = render_tip(*moment, None);
            assert!(!still.contains("data-crab"), "{still}");
            for after_success in [false, true] {
                let visit = moment.visit(after_success);
                let html = render_tip(*moment, Some(moment.visit(after_success)));
                assert!(html.contains(&format!("data-crab-why=\"{}\"", visit.situation.id())));
                assert_eq!(html.contains("data-crab-task"), visit.task);
                assert_eq!(html.contains("data-crab-cheer"), visit.cheer);
                assert!(html.contains(&format!("data-crab-about=\"{}\"", escape(visit.about))));
                assert!(html.contains(&format!("data-crab-near=\"{}\"", escape(visit.near))));
                // Without the script, the message is there as it always was.
                assert!(html.contains("src=\"/pkg/img/guide/crab-"));
                assert!(html.contains("id=\"guide-tip-title\""));
            }
        }
    }

    fn escape(text: &str) -> String {
        text.replace('&', "&#38;")
            .replace('<', "&#60;")
            .replace('>', "&#62;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;")
    }

    #[test]
    fn the_browser_does_not_keep_who_it_was() {
        let account = Uuid::new_v4();
        let of = |account| CrabView::new(account).key;
        assert_eq!(of(Some(account)), of(Some(account)));
        assert_ne!(of(Some(account)), of(Some(Uuid::new_v4())));
        assert_eq!(of(Some(account)).len(), 16);
        assert!(!of(Some(account)).contains(&account.to_string()[..8]));
        assert_eq!(of(None), "");
    }

    #[test]
    fn the_crab_is_only_a_template_until_its_script_runs() {
        let html = CrabView::new(None)
            .render()
            .expect("the crab should render");
        assert!(html.trim_start().starts_with("<template id=\"guide-crab\""));
        assert!(html.trim_end().ends_with("</template>"));
        assert!(!html.contains(" style="), "{html}");
        for call in texts::CALLS {
            assert!(html.contains(call), "{call}");
        }
        for (_, rest) in html
            .match_indices("/pkg/img/guide/parts/")
            .map(|(at, text)| html.split_at(at + text.len()))
        {
            let (part, _) = rest.split_once(".webp").expect("a picture");
            let path = format!(
                "{}/static/img/guide/parts/{part}.webp",
                env!("CARGO_MANIFEST_DIR")
            );
            assert!(std::path::Path::new(&path).exists(), "{path}");
        }
    }

    #[test]
    fn crab_dialog_renders_accessible_text() {
        let html = CrabDialogView::new(
            GuideDialogVariant::Teach,
            Some("Why a passkey?"),
            "The private key is not sent to Kubidm during authentication.",
        )
        .render()
        .expect("dialog should render");

        assert!(html.contains("data-variant=\"teach\""));
        assert!(html.contains("Why a passkey?"));
        assert!(html.contains("private key"));
    }

    #[test]
    fn valid_alternative_is_not_rendered_as_warning() {
        let html = RecommendationOptionView::new(
            GuideRecommendation::WorksOk,
            "Use a password",
            "Valid for this account and policy.",
        )
        .render()
        .expect("recommendation should render");

        assert!(html.contains("data-recommendation=\"works_ok\""));
        assert!(html.contains("Works OK"));
        assert!(!html.contains("data-severity=\"caution\""));
    }

    #[test]
    fn caution_notice_is_authoritative_alert_ui() {
        let html = SecurityNoticeView::new(
            GuideSeverity::Caution,
            Some("Action required"),
            "Your organisation requires another security step.",
        )
        .render()
        .expect("notice should render");

        assert!(html.contains("data-severity=\"caution\""));
        assert!(html.contains("role=\"alert\""));
    }

    #[test]
    fn journey_progress_is_semantic_not_a_score() {
        let html = JourneyProgressView::new(vec![
            JourneyProgressItem::new("You can sign in", None::<String>, true),
            JourneyProgressItem::new("Recovery ready", Some("Optional next step"), false),
        ])
        .render()
        .expect("progress should render");

        assert!(html.contains("Identity setup progress"));
        assert!(html.contains("data-complete=\"true\""));
        assert!(html.contains("data-complete=\"false\""));
        assert!(!html.contains("score"));
    }

    #[test]
    fn all_variants_are_stable_strings() {
        assert_eq!(GuideDialogVariant::Orient.to_string(), "orient");
        assert_eq!(GuideDialogVariant::Celebrate.to_string(), "celebrate");
        assert_eq!(GuideRecommendation::Required.to_string(), "required");
        assert_eq!(GuideRecommendation::WorksOk.to_string(), "works_ok");
        assert_eq!(GuideSeverity::Critical.to_string(), "critical");
        assert_eq!(GuidedMotionMode::Static.to_string(), "static");
    }
}
