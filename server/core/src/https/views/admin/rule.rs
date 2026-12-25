//! Kubidm: the rule of a dynamic group in words, and why it decides nothing.

use kubidm_proto::{attribute::Attribute, internal::Filter as Rule};
use kubidmd_lib::{
    constants::EntryClass,
    prelude::Uuid,
    server::directory::{
        rules::{DirectoryRule, DirectoryRuleFault},
        DirectoryRef,
    },
};

/// One thing that a rule asks for: `before`, then the target or the value, then `after`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Term {
    pub(super) before: String,
    pub(super) value: Option<String>,
    /// The entry that the value refers to.
    pub(super) target: Option<DirectoryRef>,
    pub(super) after: &'static str,
    /// What it means that the entry is not there.
    pub(super) missing: Option<&'static str>,
}

/// A rule is a tree. The template gets it as a row of parts, because it can't call itself.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Part {
    /// The title of the parts until its `Close`.
    Open(&'static str),
    Close,
    Term(Box<Term>),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Words {
    pub(super) parts: Vec<Part>,
}

/// What it means that an entry that a filter refers to is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// The rule of a dynamic group then matches nobody, see `plugins::dyngroup`.
    EndsRule,
    /// Only the part with it does.
    EndsPart,
}

impl Words {
    pub(super) fn of(rule: &DirectoryRule) -> Option<Self> {
        let filter = rule.filter.as_ref()?;
        let mut words = Words::default();
        words.add(rule, filter, false, Missing::EndsRule);
        Some(words)
    }

    /// For a filter that is not the rule of a dynamic group, but narrows a delegation.
    pub(super) fn of_scope(rule: &DirectoryRule) -> Option<Self> {
        let filter = rule.filter.as_ref()?;
        let mut words = Words::default();
        words.add(rule, filter, false, Missing::EndsPart);
        Some(words)
    }

    fn add(&mut self, rule: &DirectoryRule, filter: &Rule, not: bool, missing: Missing) {
        let (title, inner) = match (filter, not) {
            (Rule::AndNot(inner), false) if !matches!(**inner, Rule::AndNot(_)) => {
                return self.add(rule, inner, true, missing)
            }
            (Rule::AndNot(inner), _) => (
                if not { "Not this:" } else { "None of these:" },
                std::slice::from_ref(&**inner),
            ),
            (Rule::And(inner), false) => ("All of these:", inner.as_slice()),
            (Rule::And(inner), true) => ("Not all of these together:", inner.as_slice()),
            (Rule::Or(inner), false) => ("At least one of these:", inner.as_slice()),
            (Rule::Or(inner), true) => ("None of these:", inner.as_slice()),
            _ => {
                return self
                    .parts
                    .push(Part::Term(Box::new(term(rule, filter, not, missing))))
            }
        };
        self.parts.push(Part::Open(title));
        for filter in inner {
            self.add(rule, filter, false, missing);
        }
        self.parts.push(Part::Close);
    }
}

fn is_or_not(not: bool) -> &'static str {
    if not {
        "Is not"
    } else {
        "Is"
    }
}

fn term(rule: &DirectoryRule, filter: &Rule, not: bool, missing: Missing) -> Term {
    let is = is_or_not(not);
    match filter {
        Rule::Eq(attr, value) => {
            let attr = Attribute::from(attr.as_str());
            let (before, after) = match &attr {
                Attribute::Class => {
                    let class = value.to_lowercase();
                    let classes = [
                        (EntryClass::Person, "a person"),
                        (EntryClass::ServiceAccount, "a service account"),
                        (EntryClass::Account, "a person or a service account"),
                        (EntryClass::Group, "a group"),
                    ];
                    let known = classes
                        .into_iter()
                        .find(|(known, _)| known.to_string() == class);
                    if let Some((_, what)) = known {
                        return Term {
                            before: format!("{is} {what}"),
                            ..Term::default()
                        };
                    }
                    (format!("{is} of the class"), "")
                }
                Attribute::MemberOf if not => (
                    "Is not in".to_string(),
                    ", neither directly nor through another group",
                ),
                Attribute::MemberOf => ("Is in".to_string(), ", directly or through another group"),
                Attribute::DirectMemberOf => (format!("{is} a direct member of"), ""),
                Attribute::EntryManagedBy => (format!("{is} managed by"), ""),
                Attribute::Uuid => (format!("{is} exactly"), ""),
                attr => (about(attr, "is", "is not", not), ""),
            };
            // The server compares a UUID with those of entries, also if nothing has it. Any other
            // reference to nothing ends the whole rule, see `plugins::dyngroup`.
            let is_plain_value = missing == Missing::EndsPart
                || (attr == Attribute::Uuid && Uuid::parse_str(value).is_ok());
            let target = rule.names.get(value.as_str());
            Term {
                before,
                value: Some(value.clone()),
                target: target.cloned().flatten(),
                after,
                missing: (target == Some(&None)).then_some(match (is_plain_value, not) {
                    (false, _) => {
                        "There is nothing with this name or UUID, so the rule matches nobody."
                    }
                    (true, false) => {
                        "There is nothing with this UUID, so nobody matches this part."
                    }
                    (true, true) => {
                        "There is nothing with this UUID, so this part excludes nobody."
                    }
                }),
            }
        }
        Rule::Cnt(attr, value) => Term {
            before: about(
                &Attribute::from(attr.as_str()),
                "contains",
                "does not contain",
                not,
            ),
            value: Some(value.clone()),
            ..Term::default()
        },
        Rule::Pres(attr) => Term {
            before: about(&Attribute::from(attr.as_str()), "is set", "is not set", not),
            ..Term::default()
        },
        // The server has no one to compare with, so nobody is it.
        Rule::SelfUuid => Term {
            before: format!("{is} the one who asks"),
            ..Term::default()
        },
        // These have a title, see `Words::add`.
        Rule::And(_) | Rule::Or(_) | Rule::AndNot(_) => Term::default(),
    }
}

/// An attribute with a verb. There can be more than one email address, so "is not" would be wrong.
fn about(attr: &Attribute, verb: &str, not_verb: &str, not: bool) -> String {
    let what = match attr {
        Attribute::Mail if not => return format!("No email address {verb}"),
        Attribute::Mail => "An email address",
        Attribute::Name => "The username or group name",
        Attribute::Spn => "The name with the domain",
        Attribute::DisplayName => "The display name",
        Attribute::Description => "The description",
        Attribute::GidNumber => "The UNIX ID",
        Attribute::LoginShell => "The login shell",
        Attribute::AccountExpire => "The day the account ends",
        Attribute::AccountValidFrom => "The day the account starts",
        attr => return format!("The attribute {attr} {}", if not { not_verb } else { verb }),
    };
    format!("{what} {}", if not { not_verb } else { verb })
}

/// Why a rule decides nothing.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Fault {
    pub(super) what: &'static str,
    pub(super) why: String,
    pub(super) next: &'static str,
    /// The end of `next`.
    pub(super) groups: Vec<DirectoryRef>,
}

impl Fault {
    /// `is_empty` if the reader sees that there are no members. The server empties every group with
    /// a fault, but the reader may have no right to see its members.
    pub(super) fn of(rule: &DirectoryRule, is_empty: bool) -> Option<Self> {
        Some(match rule.fault.as_ref()? {
            DirectoryRuleFault::BuiltinParent { builtin, through } => {
                let names: Vec<_> = builtin.iter().map(|group| group.name.as_str()).collect();
                Fault {
                    what: if is_empty {
                        "This group has no members while it is in a built-in group."
                    } else {
                        "This group must not be in a built-in group."
                    },
                    why: format!(
                        "It is in {}, directly or through another group. Otherwise the rule would give the rights of a built-in group.",
                        names.join(", ")
                    ),
                    next: if through.is_empty() {
                        "Take it out of there. If it is there through another group, take out the one that is directly in the built-in group. Then whoever matches the rule is a member again."
                    } else {
                        "Take out the group that is directly in the built-in group. That is this group or one that contains it. The way there goes through:"
                    },
                    groups: through.clone(),
                }
            }
            DirectoryRuleFault::SelfDependent => Fault {
                what: if is_empty {
                    "This group has no members while its rule asks for them."
                } else {
                    "This rule asks for the members that it decides itself."
                },
                why: "It asks who is in this group, in a group that contains it, or in a group whose rule leads back here. So nothing decides who is in it.".to_string(),
                next: "Change the rule so that it asks only for other groups. If it does already, look at the rules of those groups, and at what this group is in. The server log names all groups that take part in it.",
                groups: Vec::new(),
            },
            DirectoryRuleFault::Excludes { groups, hidden } => {
                let names: Vec<_> = groups
                    .iter()
                    .map(|group| group.name.as_str())
                    .chain(hidden.then_some("a group that you can't open"))
                    .collect();
                Fault {
                    what: if is_empty {
                        "This group has no members while its rule excludes a group that lacks members."
                    } else {
                        "This rule excludes a group that lacks members."
                    },
                    why: format!(
                        "It leaves out whoever is in {}. Members are missing there, because the server keeps a dynamic group empty until it is corrected. Otherwise this rule would let in people who should stay out.",
                        names.join(" or ")
                    ),
                    next: "Correct the dynamic group that is kept empty. Its page and the server log say what is wrong. Then whoever matches this rule is a member again. Or change this rule so that it no longer excludes that group.",
                    groups: Vec::new(),
                }
            }
            DirectoryRuleFault::Unseen => Fault {
                what: if is_empty {
                    "The server keeps this group empty."
                } else {
                    "This rule decides nothing now."
                },
                why: "Your account has no right to see why.".to_string(),
                next: "The server log says why, and what to correct.",
                groups: Vec::new(),
            },
        })
    }
}

#[cfg(test)]
#[path = "rule_tests.rs"]
mod tests;
