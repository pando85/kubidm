//! Why the sign-in policies of a client stopped a person, in general words, for the person's own
//! page in the web UI.
//!
//! A [`SignInCause`] never holds a value of a policy that would help to get around it or that
//! describes the organisation: no networks, no times, no names and not how many policies there
//! are. The one detail is the credential that the person has to sign in with, because without it
//! nobody could meet the requirement.

use super::{SignInPolicy, SignInPolicyReason};
use crate::idm::oauth2::{AuthoriseResponse, Oauth2Error};
use crate::value::CredentialType;

/// The general cause that the person is told. When there are several, it is the one that the person
/// can do least about, whatever the order of the policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInCause {
    /// A policy has values that the server can't read, so it denies everybody.
    BrokenRules,
    /// The account is outside its validity window, or the session has ended.
    AccountState,
    /// The app is closed at this time.
    Time,
    /// The person's address is not in an allowed network.
    Network,
    /// The person signed in a moment ago, and this server has not recorded the session yet. So it
    /// can't tell how strong the credential was.
    SessionPending,
    /// The person has to sign in with a credential that is at least this strong.
    Credential(CredentialType),
    /// The person has to confirm who they are again.
    AuthAge,
}

impl SignInCause {
    /// The less a person can do about a cause, the lower: a person who is told to change the
    /// network should not find out afterwards that the app is closed now, and nobody should add a
    /// passkey for an app that they can't open from here.
    fn rank(self) -> u8 {
        match self {
            SignInCause::BrokenRules => 0,
            SignInCause::AccountState => 1,
            SignInCause::Time => 2,
            SignInCause::Network => 3,
            SignInCause::SessionPending => 4,
            SignInCause::Credential(_) => 5,
            SignInCause::AuthAge => 6,
        }
    }

    /// The cause to tell when both apply, whatever their order: the one that the person can do
    /// least about, and of two credentials the stronger one, which meets both requirements.
    pub(super) fn or(self, other: Self) -> Self {
        match (self, other) {
            (SignInCause::Credential(this), SignInCause::Credential(that)) => {
                SignInCause::Credential(this.max(that))
            }
            _ if other.rank() < self.rank() => other,
            _ => self,
        }
    }

    /// The cause to tell for the `reasons` of one policy.
    pub(super) fn of(policy: &SignInPolicy, reasons: &[SignInPolicyReason]) -> Option<Self> {
        reasons
            .iter()
            .filter_map(|reason| match reason {
                SignInPolicyReason::InvalidPolicy => Some(SignInCause::BrokenRules),
                SignInPolicyReason::AccountState => Some(SignInCause::AccountState),
                SignInPolicyReason::CredentialTypeMinimum => {
                    policy.minimum.map(SignInCause::Credential)
                }
                SignInPolicyReason::MaxAuthAge => Some(SignInCause::AuthAge),
                SignInPolicyReason::SourceCidr => Some(SignInCause::Network),
                SignInPolicyReason::TimeWindow => Some(SignInCause::Time),
            })
            .reduce(SignInCause::or)
    }
}

/// The answer to an authorisation request, and why the sign-in policies gave it.
#[derive(Debug)]
pub struct ExplainedAuthorisation {
    /// The answer. This is all that the OAuth2 client and the JSON API may learn.
    pub answer: Result<AuthoriseResponse, Oauth2Error>,
    /// Set when the sign-in policies, or the requested `acr_values`, did not let the request
    /// proceed. Only for the person's own page: never send it to the client, not even in a
    /// redirect.
    pub cause: Option<SignInCause>,
}

/// An answer that the policies had no part in.
impl From<Result<AuthoriseResponse, Oauth2Error>> for ExplainedAuthorisation {
    fn from(answer: Result<AuthoriseResponse, Oauth2Error>) -> Self {
        ExplainedAuthorisation {
            answer,
            cause: None,
        }
    }
}
