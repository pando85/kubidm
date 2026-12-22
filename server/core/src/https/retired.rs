//! Kubidm: settings of features that are gone. They do nothing, and never stop a start.

/// The guided mode of the web interface, a mascot that explained some pages.
const RETIRED: [&str; 2] = ["KUBIDM_GUIDED_UI", "KUBIDM_GUIDED_MOTION"];

fn retired(is_set: impl Fn(&str) -> bool) -> Vec<&'static str> {
    RETIRED.into_iter().filter(|name| is_set(name)).collect()
}

pub(super) fn warn_retired_settings() {
    for name in retired(|name| std::env::var_os(name).is_some()) {
        warn!("{name} is ignored: the web interface has no guided mode any more. Remove the variable.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_settings_that_are_set() {
        assert!(retired(|_| false).is_empty());
        assert_eq!(
            retired(|name| name == "KUBIDM_GUIDED_UI"),
            ["KUBIDM_GUIDED_UI"]
        );
        assert_eq!(retired(|_| true).len(), 2);
    }
}
