use my_http_server::macros::MyHttpObjectStructure;
use serde::*;

use crate::{google_sessions::SignedInUser, oauth::unix_seconds_to_rfc3339};

/// Somebody who is let in now by their sign-in with Google, or because the address is theirs, and
/// where from.
#[derive(MyHttpObjectStructure, Serialize)]
pub struct SignedInUserHttpModel {
    /// The way they sign in by: what `google_auth:` of an endpoint names.
    pub google_auth: String,
    /// An email, or the name an ip list gives to the user of the address.
    pub user: String,
    /// An IPv6 address which was signed in from is told by its /64 network. `claude.ai` - any
    /// address of Anthropic: its connectors come from there.
    pub ip: String,
    /// ISO-3. `null` - not known.
    pub country: Option<String>,
    /// `null` - never from there: the address is theirs.
    pub signed_in: Option<String>,
    /// `null` - for as long as the address is theirs: by the ip list `ip_list`, or by the whitelist
    /// of `google_auth`.
    pub until: Option<String>,
    /// The ip list which says that the address is theirs.
    pub ip_list: Option<String>,
}

impl SignedInUserHttpModel {
    pub fn new(user: SignedInUser) -> Self {
        Self {
            google_auth: user.google_auth,
            user: user.user,
            ip: user.ip,
            country: user.country,
            signed_in: user.signed_in.map(unix_seconds_to_rfc3339),
            until: user.until.map(unix_seconds_to_rfc3339),
            ip_list: user.ip_list,
        }
    }
}
