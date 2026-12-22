//! Kubidm: the band of the redesigned pages. It holds the name and logo of this site and one
//! sentence, the `h1`, that says what is going on. How to use it is in `UI_LAB.md`.
//!
//! Sentences contain names that users and applications chose. They are kept as separate parts,
//! and the templates in `templates/kit/` escape each one.

use crate::{branding::Site, https::branding::site_of};
use kubidmd_lib::idm::server::DomainInfoRead;
use std::{borrow::Cow, sync::Arc};

/// Longer sentences get a smaller font on the facing halves.
const LONG_STATEMENT_CHARS: usize = 60;

/// What stands before a name in a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mark {
    Initials(String),
    /// A person whose name has no letters to take initials from.
    Person,
    Group,
    App,
    /// An application with its own image, by URL.
    Image(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Text(Cow<'static, str>),
    Strong(Cow<'static, str>),
    Name { name: String, mark: Mark },
}

#[derive(Debug, Clone)]
pub(crate) struct Band {
    /// The name and logo of this site, shown by `templates/kit/brand.html`.
    pub(crate) brand: Arc<Site>,
    pub(crate) statement: Vec<Part>,
    pub(crate) note: Option<Cow<'static, str>>,
    pub(crate) focus: bool,
}

// The pages that use the rest are rebuilt one pull request at a time.
#[allow(dead_code)]
impl Band {
    pub(crate) fn new(domain_info: &DomainInfoRead) -> Self {
        Self::bare(site_of(domain_info))
    }

    /// For the sentence alone, without the name and logo of a request.
    pub(crate) fn bare(brand: Arc<Site>) -> Self {
        Band {
            brand,
            statement: Vec::new(),
            note: None,
            focus: false,
        }
    }

    /// Plain words. Spaces between parts are part of the words.
    pub(crate) fn text(mut self, text: impl Into<Cow<'static, str>>) -> Self {
        self.statement.push(Part::Text(text.into()));
        self
    }

    /// Words that stand out but name nobody, such as "3 groups".
    pub(crate) fn strong(mut self, text: impl Into<Cow<'static, str>>) -> Self {
        self.statement.push(Part::Strong(text.into()));
        self
    }

    /// The name of a person, with their initials.
    pub(crate) fn person(self, name: impl Into<String>) -> Self {
        let name = name.into();
        let mark = initials(&name).map_or(Mark::Person, Mark::Initials);
        self.name(name, mark)
    }

    pub(crate) fn group(self, name: impl Into<String>) -> Self {
        self.name(name.into(), Mark::Group)
    }

    /// The name of an application, with the URL of its image if it has one.
    pub(crate) fn app(self, name: impl Into<String>, image: Option<String>) -> Self {
        self.name(name.into(), image.map_or(Mark::App, Mark::Image))
    }

    /// One more line below the sentence.
    pub(crate) fn note(mut self, note: impl Into<Cow<'static, str>>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Moves the focus to the sentence, so that a screen reader says it. For pages that take the
    /// place of another one without being asked for.
    pub(crate) fn focus(mut self) -> Self {
        self.focus = true;
        self
    }

    pub(crate) fn is_long(&self) -> bool {
        self.statement
            .iter()
            .map(|part| match part {
                Part::Text(text) | Part::Strong(text) => text.chars().count(),
                Part::Name { name, .. } => name.chars().count(),
            })
            .sum::<usize>()
            > LONG_STATEMENT_CHARS
    }

    fn name(mut self, name: String, mark: Mark) -> Self {
        self.statement.push(Part::Name { name, mark });
        self
    }
}

/// The initials of the first two words that start with a letter. The domain of an SPN does not count.
pub(crate) fn initials(name: &str) -> Option<String> {
    let initials: String = name
        .split('@')
        .next()
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || matches!(c, '.' | '_'))
        .filter_map(|word| word.chars().next().filter(|first| first.is_alphabetic()))
        .take(2)
        .flat_map(char::to_uppercase)
        .collect();
    (!initials.is_empty()).then_some(initials)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::views::{
        navbar::{NavbarCtx, Page},
        Urls,
    };
    use askama::Template;

    #[derive(Template)]
    #[template(path = "kit/band_facing.html")]
    struct Facing {
        band: Band,
    }

    #[derive(Template)]
    #[template(path = "navbar.html")]
    struct Slim {
        navbar_ctx: NavbarCtx,
    }

    fn slim(band: Band) -> Slim {
        let domain_info = kubidmd_lib::server::DomainInfo::new_test().read();
        Slim {
            navbar_ctx: NavbarCtx::from_parts(
                &domain_info,
                &Default::default(),
                "ines.varga",
                Page::Apps,
                0,
            )
            .say(|_| band),
        }
    }

    fn band() -> Band {
        Band::new(&kubidmd_lib::server::DomainInfo::new_test().read())
    }

    #[test]
    fn names_and_images_are_escaped() {
        let evil = r#"<img src=x onerror="alert(1)">"#;
        let band = band()
            .text("<i>")
            .strong(evil)
            .person(evil)
            .group(evil)
            .app(evil, None)
            .app(evil, Some(r#"/x" onerror="alert(1)"#.to_string()))
            .note(evil);
        for html in [
            Facing { band: band.clone() }.render().expect("render"),
            slim(band).render().expect("render"),
        ] {
            assert!(!html.contains("<i>"), "{html}");
            assert!(!html.contains("<img src=x"), "{html}");
            assert!(!html.contains(r#"onerror=""#), "{html}");
            assert_eq!(html.matches("&#60;img src=x").count(), 6, "{html}");
            assert_eq!(html.matches("<h1").count(), 1, "{html}");
        }
    }

    #[test]
    fn sentence_keeps_its_spaces() {
        let html = Facing {
            band: band().text("Now the password for ").person("ines.varga"),
        }
        .render()
        .expect("render");
        assert!(
            html.contains(
                r#"<h1>Now the password for <span class="k-name"><span class="k-mark" aria-hidden="true"><span>IV</span></span>ines.varga</span></h1>"#
            ),
            "{html}"
        );
    }

    #[test]
    fn long_sentences_are_marked() {
        assert!(!band().person("x".repeat(60)).is_long());
        let long = band().person("ß".repeat(55)).text(" is it").focus();
        assert!(long.is_long());
        let html = Facing { band: long }.render().expect("render");
        assert!(
            html.contains(r#"<h1 class="is-long" tabindex="-1" autofocus>"#),
            "{html}"
        );
    }

    #[test]
    fn initials_of_names() {
        for (name, expected) in [
            ("ines.varga", Some("IV")),
            ("Jonas Okafor", Some("JO")),
            ("Maximiliane-Charlotte von Hohenberg", Some("MV")),
            ("alice@idm.example.com", Some("A")),
            ("Дмитрий Пример", Some("ДП")),
            ("4711", None),
            ("", None),
        ] {
            assert_eq!(initials(name).as_deref(), expected, "{name}");
        }
    }
}
