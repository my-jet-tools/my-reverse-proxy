use crate::types::Email;

use super::SignInPage;

/// What a request to an endpoint with `google_auth` comes to.
pub enum SignInOutcome {
    /// It is of a signed-in user, and goes on.
    SignedIn(Email),
    /// It is of a signed-in user whose email is of a domain which is not let in any more.
    NotAllowed,
    /// The proxy answers it: a sign-in, a sign-out, or what is in the way of one.
    Page(SignInPage),
}
