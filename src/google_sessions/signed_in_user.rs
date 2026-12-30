use super::is_anthropic;
use crate::{secure::PersonAtIp, types::ClientKey};

/// What the addresses of Anthropic are shown as: they are of claude.ai, whoever its user is.
const CLAUDE_AI: &str = "claude.ai";

/// Somebody who is let in now, and where from: they have signed in with Google there, or the
/// address is theirs - by the whitelist, or by an ip list. It is for the people who run the proxy;
/// whether a request is let in is told by [`super::who_is`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInUser {
    /// The way they sign in by: what `google_auth:` of an endpoint names.
    pub google_auth: String,
    /// An email, or the name an ip list gives to the user of the address.
    pub user: String,
    /// The address; of an IPv6 one which was signed in from - its /64 network. `claude.ai` - any
    /// address of Anthropic.
    pub ip: String,
    /// The ISO-3 code of the country of the address. `None`: it is not known, or tells nothing.
    pub country: Option<String>,
    /// When they signed in there last. `None`: they have not, the address is theirs. Here and below
    /// - unix seconds.
    pub signed_in: Option<i64>,
    /// Until when they are let in from there with no other sign-in. `None`: for as long as the
    /// address is theirs.
    pub until: Option<i64>,
    /// The ip list the address is theirs by. `None`: it is by the whitelist, or it is not.
    pub ip_list: Option<String>,
}

impl SignedInUser {
    pub(super) fn who_signed_in(
        google_auth: &str,
        email: &str,
        address: ClientKey,
        signed_in: i64,
        until: i64,
    ) -> Self {
        let ip = address.first_ip();

        let (ip, country) = if is_anthropic(ip) {
            (CLAUDE_AI.to_string(), None)
        } else {
            (address.to_string(), crate::ip_db::lookup_country_iso3(ip))
        };

        Self {
            google_auth: google_auth.to_string(),
            user: email.to_string(),
            ip,
            country,
            signed_in: Some(signed_in),
            until: Some(until),
            ip_list: None,
        }
    }

    pub(super) fn whose_the_address_is(
        google_auth: &str,
        person: &PersonAtIp<'_>,
        signed_in: Option<i64>,
    ) -> Self {
        Self {
            google_auth: google_auth.to_string(),
            user: person.user.as_str().to_string(),
            ip: person.ip.to_string(),
            country: crate::ip_db::lookup_country_iso3(person.ip),
            signed_in,
            until: None,
            ip_list: person.ip_list.map(|id| id.to_string()),
        }
    }
}
