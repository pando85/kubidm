use super::{
    band::Band,
    constants::Urls,
    navbar::{NavbarCtx, Page},
};
use crate::https::extractors::DomainInfo;
use askama::Template;
use askama_web::WebTemplate;
use kubidm_proto::internal::UiHint;

#[derive(Template, WebTemplate)]
#[template(path = "ui_lab.html")]
pub(super) struct UiLabView;

pub(super) async fn view_lab_get() -> UiLabView {
    UiLabView
}

/// The band partials with every kind of name, one of them with markup.
fn example_band(domain_info: &kubidmd_lib::idm::server::DomainInfoRead) -> Band {
    Band::new(domain_info)
        .person("ines.varga")
        .text(" of ")
        .group("vpn_users")
        .text(" opens ")
        .app("<b>Team</b> Wiki", None)
        .text(" with ")
        .strong("3 rights")
        .note("One membership ends on 5 January 2027.")
}

#[derive(Template, WebTemplate)]
#[template(path = "kit/example_slim.html")]
pub(super) struct ExampleSlimView {
    navbar_ctx: NavbarCtx,
}

/// The slim band and the navigation, with every entry.
pub(super) async fn view_band_slim_get(DomainInfo(domain_info): DomainInfo) -> ExampleSlimView {
    let hints = std::collections::BTreeSet::from([UiHint::ExperimentalFeatures]);
    let spn = "ines.varga@idm.example.com";
    ExampleSlimView {
        navbar_ctx: NavbarCtx::from_parts(&domain_info, &hints, spn, Page::People, 3)
            .say(|_| example_band(&domain_info)),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "kit/example_facing.html")]
pub(super) struct ExampleFacingView {
    band: Band,
}

impl ExampleFacingView {
    fn band(&self) -> &Band {
        &self.band
    }
}

pub(super) async fn view_band_facing_get(DomainInfo(domain_info): DomainInfo) -> ExampleFacingView {
    ExampleFacingView {
        band: example_band(&domain_info),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_lab_template_renders_story_harness() {
        let html = UiLabView.render().expect("UI Lab template should render");

        assert!(html.contains("data-ui-lab"));
        assert!(html.contains("data-story=\"first-login\""));
        assert!(html.contains("ui-lab-preview"));
    }
}
