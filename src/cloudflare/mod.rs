//! `cloudflare:` of an endpoint: whether its hostname is proxied by Cloudflare (see
//! [`CloudflareMode`]).
//!
//! - `true`: nothing but Cloudflare may reach it. A connection to it is taken only from the
//!   networks Cloudflare publishes (read at startup and then every hour - see
//!   [`CloudflareIpRanges`]), and every request is served by the rules of Cloudflare.
//! - `false`: no request is served by the rules of Cloudflare.
//! - Not set: a request from the networks of Cloudflare is served by its rules, any other one -
//!   or every one, until the networks are read - as on a `false` endpoint.
//!
//! The rules of Cloudflare: the client of a request is the address of its `CF-Connecting-IP`,
//! which Cloudflare always writes itself. The allow-lists, the country, the logs and
//! `X-Forwarded-For` (`<client>, <Cloudflare server>`) are of it. Anything else - a connection
//! from elsewhere to a `true` endpoint, a request without one valid `CF-Connecting-IP`, the
//! networks not read yet on a `true` endpoint - is closed without a word, and journaled (see
//! [`DeviationJournal`]).
//!
//! Any other request's client is the peer of the connection, and `X-Forwarded-For` is its address
//! alone - what the client sent under that name, or under any other one which tells who it is,
//! never reaches the upstream (see [`RequestClient::takes_away_header`]).
//!
//! On a connection of the endpoint's `load_balancer` - with `cloudflare: true` it stands between
//! Cloudflare and this proxy - the peer is not of the connection but of each request: the address
//! the balancer wrote down as the one which connected to it (see [`crate::types::LoadBalancer`]).
//! All of the above is of that address. What is closed without a word is answered there, with a
//! bare `400`.
//!
//! The journal also takes every request closed for a header of `request_with_header_only` (see
//! [`crate::required_headers`]) - on an endpoint with or without Cloudflare.

mod client;
pub use client::*;
mod deviation_journal;
pub use deviation_journal::*;
mod ip_cidr;
pub use ip_cidr::*;
mod ip_ranges;
pub use ip_ranges::*;

use crate::types::ConnectionIp;

/// Writes `deviation` of a connection from `peer` to `endpoint` to the journal. `host`: what the
/// client named, by SNI or by `Host`.
pub fn journal(endpoint: &str, peer: &ConnectionIp, host: Option<&[u8]>, deviation: Deviation) {
    crate::app::APP_CTX
        .cloudflare_deviations
        .write(endpoint, peer, None, host, deviation);
}

/// Writes `deviation` of a request of `client`, on a connection from `peer`, to the journal - with
/// the client, when it is not the peer: the address of `CF-Connecting-IP` of a request through
/// Cloudflare. `host`: what the request named, by its uri or by `Host`.
pub fn journal_request(
    endpoint: &str,
    peer: &ConnectionIp,
    client: &RequestClient,
    host: Option<&[u8]>,
    deviation: Deviation,
) {
    let client = if client.is_via_cloudflare() {
        client.ip.get_ip_addr()
    } else {
        None
    };

    crate::app::APP_CTX
        .cloudflare_deviations
        .write(endpoint, peer, client, host, deviation);
}

/// [`peer_deviation`] against the networks the proxy read, journaled. Whether the connection goes
/// on.
pub fn connection_may_go_on(
    endpoint: &str,
    mode: CloudflareMode,
    peer: &ConnectionIp,
    host: Option<&[u8]>,
) -> bool {
    let Some(deviation) = peer_deviation(mode, peer, &crate::app::APP_CTX.cloudflare_ip_ranges)
    else {
        return true;
    };

    let goes_on = !deviation.closes_connection();
    journal(endpoint, peer, host, deviation);
    goes_on
}

/// [`request_client`] against the networks the proxy read, journaled. `None`: the connection is
/// closed without a word.
pub fn client_of_request<'h, I>(
    endpoint: &str,
    mode: CloudflareMode,
    peer: ConnectionIp,
    cf_connecting_ip: impl FnOnce() -> I,
    host: Option<&[u8]>,
) -> Option<RequestClient>
where
    I: IntoIterator<Item = &'h [u8]>,
{
    match request_client(
        mode,
        peer,
        cf_connecting_ip,
        &crate::app::APP_CTX.cloudflare_ip_ranges,
    ) {
        Ok(client) => Some(client),
        Err(deviation) => {
            journal(endpoint, &peer, host, deviation);
            None
        }
    }
}

/// In the tests the IPv6 loopback is a network of Cloudflare: a test which comes through
/// Cloudflare connects from `::1`, every other one from `127.0.0.1` - and is served on an endpoint
/// without `cloudflare:` as one which did not. The other one is a network Cloudflare really has:
/// a test which comes through a load balancer names a server of it in `X-Forwarded-For`. Each test
/// which needs it sets the very same list, so the tests which run at once agree on it.
#[cfg(test)]
pub fn the_ipv6_loopback_is_cloudflare_in_tests() {
    crate::app::APP_CTX.cloudflare_ip_ranges.replace(vec![
        IpCidr::parse("::1/128").unwrap(),
        IpCidr::parse("104.16.0.0/13").unwrap(),
    ]);
}
