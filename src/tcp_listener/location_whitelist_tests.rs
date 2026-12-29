//! Where does an access setting of a LOCATION (its own `whitelisted_ip` first of all) refuse a
//! request, and where does it not - for every endpoint type.
//!
//! Nothing here is mocked on the proxy side. A settings document is parsed from YAML and every
//! host of it is compiled by `scripts::compile_host_configuration`, the function
//! `flows::load_everything_from_settings` compiles a settings file with; the result is published
//! into `APP_CTX.current_configuration` the way that flow does; and the port is served by the
//! real accept loop (`start_listen_tcp_server`), so a request travels the whole way from
//! `accept` to the upstream. Only reading `~/.my-reverse-proxy` and the `${variables}`
//! substitution are skipped.
//!
//! The client always connects from 127.0.0.1, which is what `accept` reports, so "listed" and
//! "not listed" are decided by what the list holds: [`CLIENT_IS_LISTED`] or
//! [`CLIENT_IS_NOT_LISTED`].
//!
//! Every probe starts an upstream of its own, so `upstream_requests` says whether THIS request
//! was proxied, whatever the client was answered.
//!
//! No cell of the table goes against its setting: where an endpoint type can not apply one - a
//! header or a session on `mcp`, `google_auth` without TLS - the endpoint serves nobody.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use my_tls::tokio_rustls::{
    client::TlsStream,
    rustls::{
        self,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
        DigitallySignedStruct, SignatureScheme,
    },
    TlsConnector,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::test_ports::free_port;
use crate::{
    configurations::EndpointPort, settings::SettingsModel, settings_compiled::SettingsCompiled,
};

mod load_balancer;

const TIMEOUT: Duration = Duration::from_secs(10);

const UPSTREAM_BODY: &str = "answered by the upstream";

/// The list of the README's "IP Whitelisting" section. The client (127.0.0.1) is not in it.
const CLIENT_IS_NOT_LISTED: &[&str] = &["10.0.0.5", "10.0.0.1-10.0.0.5"];

/// A list the client (127.0.0.1) is in.
const CLIENT_IS_LISTED: &[&str] = &["127.0.0.1"];

/// Countries without the one the loopback is of in the tests
/// ([`crate::types::LOOPBACK_COUNTRY_IN_TESTS`], UA).
const CLIENT_COUNTRY_IS_NOT_LISTED: &[&str] = &["DE", "USA"];

/// The loopback's country of the tests, among others - written as a code of three letters too.
const CLIENT_COUNTRY_IS_LISTED: &[&str] = &["DE", "ukr"];

/// A list with no entry: nobody is let in.
const EMPTY_LIST: &[&str] = &[];

/// `*` among the entries: everybody is let in - the client being in none of the others.
const EVERYBODY: &[&str] = &["10.0.0.5", "*"];

/// A country list of `*` and countries the client is not of: everybody is let in.
const EVERY_COUNTRY: &[&str] = &["DE", "*"];

/// The key the location of `location_api_keys_auth` takes in `X-Api-Key`.
const LOCATION_TOKEN: &str = "location-secret-key";

/// The README, to take its own example from - with `\n` line ends, which a checkout on Windows
/// may have turned into `\r\n`.
fn readme() -> String {
    include_str!("../../README.md").replace("\r\n", "\n")
}

// ---------------------------------------------------------------------------------------------
// The claim itself, on the README's own example
// ---------------------------------------------------------------------------------------------

/// "Same rules can be applied to any location" - and the example under it is `type: https`.
const README_LOCATION_EXAMPLE: &str = "hosts:\n  localhost:443:\n    endpoint:\n      type: https\n\n    locations:\n    - proxy_pass_to: http://10.0.0.4:7702\n      whitelisted_ip: id_of_ip_list \n";

const README_IP_LIST: &str =
    "ip_white_lists:\n  id_of_ip_list:\n    - \"10.0.0.5\"\n    - \"10.0.0.1-10.0.0.5\"\n";

/// The README's location example, verbatim but for the port, the upstream address and the id of
/// the list, with the README's own list (10.0.0.5, 10.0.0.1-10.0.0.5): a request from 127.0.0.1
/// is refused, and the upstream does not see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readme_location_example_on_https_refuses_an_address_which_is_not_in_the_list() {
    assert!(readme().contains(README_LOCATION_EXAMPLE));
    assert!(readme().contains(README_IP_LIST));

    my_tls::install_default_crypto_providers();

    let upstream = Upstream::start().await;
    let port = free_port().await;
    let list_id = unique_id("readme");

    let yaml = format!("{README_LOCATION_EXAMPLE}\n{README_IP_LIST}")
        .replace("localhost:443", &format!("localhost:{port}"))
        .replace(
            "http://10.0.0.4:7702",
            &format!("http://127.0.0.1:{}", upstream.port),
        )
        .replace("id_of_ip_list", &list_id);

    println!("--- settings ---\n{yaml}");

    apply_settings(&yaml).await;
    serve(port);

    let host = format!("localhost:{port}");
    let reply = send(Client::TlsHttp1, port, "localhost", &host, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;

    println!("--- outcome ---\n{outcome:#?}");

    assert!(
        outcome.refused(),
        "the request was not refused: {outcome:#?}"
    );
    assert_eq!(outcome.status, Some(401));

    // The same settings with the same line moved from the location to the endpoint: the same
    // client is not let in either.
    let upstream = Upstream::start().await;
    let port = free_port().await;
    let list_id = unique_id("readme");

    let yaml = format!("{README_LOCATION_EXAMPLE}\n{README_IP_LIST}")
        .replace("      whitelisted_ip: id_of_ip_list \n", "")
        .replace(
            "      type: https\n",
            "      type: https\n      whitelisted_ip: id_of_ip_list\n",
        )
        .replace("localhost:443", &format!("localhost:{port}"))
        .replace(
            "http://10.0.0.4:7702",
            &format!("http://127.0.0.1:{}", upstream.port),
        )
        .replace("id_of_ip_list", &list_id);

    println!("--- settings, the list on the endpoint ---\n{yaml}");

    apply_settings(&yaml).await;
    serve(port);

    let host = format!("localhost:{port}");
    let reply = send(Client::TlsHttp1, port, "localhost", &host, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;

    println!("--- outcome ---\n{outcome:#?}");

    assert!(outcome.refused(), "the request was served: {outcome:#?}");
}

// ---------------------------------------------------------------------------------------------
// Every endpoint type against every setting
// ---------------------------------------------------------------------------------------------

/// One row of the table: what is configured, and what the request carries.
#[derive(Clone, Copy)]
struct Setup {
    name: &'static str,
    /// `whitelisted_ip` of the LOCATION: what the list it names holds.
    location_list: Option<&'static [&'static str]>,
    /// The location names a list which `ip_white_lists` does not declare.
    location_list_is_not_declared: bool,
    /// A second host of the same settings names the location's list as its ENDPOINT whitelist.
    /// An endpoint is the only thing which loads a list (`get_endpoint_white_listed_ip`).
    another_endpoint_uses_the_list: bool,
    /// `whitelisted_ip` of the ENDPOINT: what the list it names holds.
    endpoint_list: Option<&'static [&'static str]>,
    /// The endpoint names a list which `ip_white_lists` does not declare.
    endpoint_list_is_not_declared: bool,
    /// `whitelisted_country` of the LOCATION: the countries of the list it names.
    location_countries: Option<&'static [&'static str]>,
    /// The location names a list which `country_white_lists` does not declare.
    location_countries_are_not_declared: bool,
    /// `whitelisted_country` of the ENDPOINT: the countries of the list it names.
    endpoint_countries: Option<&'static [&'static str]>,
    /// The endpoint names a list which `country_white_lists` does not declare.
    endpoint_countries_are_not_declared: bool,
    /// `api_keys_auth` of the location, with a set of `api_keys:` it names.
    location_api_keys_auth: bool,
    /// `google_auth` of the endpoint.
    endpoint_google_auth: bool,
    /// `allowed_users` of the endpoint.
    endpoint_allowed_users: bool,
    /// The request carries the `X-Api-Key` the location asks for.
    request_is_authorized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    /// Proxied, as the setting says: 200 with the upstream's body, and the upstream saw the
    /// request.
    Served,
    /// Not proxied, as the setting says: the upstream never saw the request.
    Refused,
}

impl Expected {
    fn is_served(self) -> bool {
        matches!(self, Expected::Served)
    }
}

const SERVED: Option<Expected> = Some(Expected::Served);
const REFUSED: Option<Expected> = Some(Expected::Refused);

/// The endpoint types, in the order of the columns of [`TABLE`].
const ENDPOINTS: [Endpoint; 7] = [
    Endpoint::Http,
    Endpoint::Https,
    Endpoint::Http2,
    Endpoint::Https2OverH2,
    Endpoint::Https2OverHttp1,
    Endpoint::Mcp,
    Endpoint::Tcp,
];

/// What the proxy does. The columns are [`ENDPOINTS`]:
/// http, https, http2, https2 (h2 client), https2 (http/1.1 client), mcp, tcp.
#[rustfmt::skip]
const TABLE: &[(Setup, [Option<Expected>; 7])] = &[
    (Setup { name: "nothing configured", ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),

    // --- the location's own whitelisted_ip ---------------------------------------------------
    //
    // A list is loaded into the live configuration by an ENDPOINT which names it
    // (`get_endpoint_white_listed_ip`) and by nothing else, and the hyper path takes a list which
    // is not loaded for one nobody is in. So "listed" needs two rows: with the list also named by
    // an endpoint somewhere in the settings, and with the location alone naming it.
    (Setup { name: "LOCATION whitelisted_ip, client NOT listed (list also used by an endpoint)",
             location_list: Some(CLIENT_IS_NOT_LISTED), another_endpoint_uses_the_list: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_ip, client listed     (list also used by an endpoint)",
             location_list: Some(CLIENT_IS_LISTED), another_endpoint_uses_the_list: true, ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),
    (Setup { name: "LOCATION whitelisted_ip, client NOT listed (only the location names the list)",
             location_list: Some(CLIENT_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_ip, client listed     (only the location names the list)",
             location_list: Some(CLIENT_IS_LISTED), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),

    // --- the endpoint's whitelisted_ip, for comparison ---------------------------------------
    (Setup { name: "ENDPOINT whitelisted_ip, client NOT listed",
             endpoint_list: Some(CLIENT_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_ip, client listed",
             endpoint_list: Some(CLIENT_IS_LISTED), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),

    // --- whitelisted_country: the country of the client's address ----------------------------
    (Setup { name: "LOCATION whitelisted_country, client's country NOT listed",
             location_countries: Some(CLIENT_COUNTRY_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_country, client's country listed",
             location_countries: Some(CLIENT_COUNTRY_IS_LISTED), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),
    (Setup { name: "ENDPOINT whitelisted_country, client's country NOT listed",
             endpoint_countries: Some(CLIENT_COUNTRY_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_country, client's country listed",
             endpoint_countries: Some(CLIENT_COUNTRY_IS_LISTED), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),

    // Both lists named: a client has to pass both - a country list never opens what an ip list
    // keeps closed, nor the other way round.
    (Setup { name: "ENDPOINT whitelisted_ip listed, whitelisted_country NOT listed",
             endpoint_list: Some(CLIENT_IS_LISTED),
             endpoint_countries: Some(CLIENT_COUNTRY_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_ip NOT listed, whitelisted_country listed",
             endpoint_list: Some(CLIENT_IS_NOT_LISTED),
             endpoint_countries: Some(CLIENT_COUNTRY_IS_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_country listed, LOCATION whitelisted_country NOT listed",
             endpoint_countries: Some(CLIENT_COUNTRY_IS_LISTED),
             location_countries: Some(CLIENT_COUNTRY_IS_NOT_LISTED), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),

    // --- an empty list, `*`, a list which is not declared -------------------------------------
    //
    // An empty list lets nobody in, and so does a list which is not declared - the host loads
    // all the same. `*` among the entries lets everybody in.
    (Setup { name: "LOCATION whitelisted_ip, the list is empty",
             location_list: Some(EMPTY_LIST), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_ip, the list is not declared",
             location_list_is_not_declared: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_ip, * among the entries",
             location_list: Some(EVERYBODY), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),
    (Setup { name: "ENDPOINT whitelisted_ip, the list is empty",
             endpoint_list: Some(EMPTY_LIST), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_ip, the list is not declared",
             endpoint_list_is_not_declared: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_ip, * among the entries",
             endpoint_list: Some(EVERYBODY), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),
    (Setup { name: "LOCATION whitelisted_country, the list is empty",
             location_countries: Some(EMPTY_LIST), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_country, the list is not declared",
             location_countries_are_not_declared: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION whitelisted_country, * among the entries",
             location_countries: Some(EVERY_COUNTRY), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),
    (Setup { name: "ENDPOINT whitelisted_country, the list is empty",
             endpoint_countries: Some(EMPTY_LIST), ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_country, the list is not declared",
             endpoint_countries_are_not_declared: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT whitelisted_country, * among the entries",
             endpoint_countries: Some(EVERY_COUNTRY), ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, SERVED, SERVED]),

    // --- the other access settings -----------------------------------------------------------
    //
    // `mcp` and `tcp` forward bytes: they read no request, so they can check neither a header
    // nor a session. An endpoint which was told to serves nobody - the right `X-Api-Key` does
    // not open it. So does an `http` / `http2` endpoint with `google_auth`, which needs TLS.
    (Setup { name: "LOCATION api_keys_auth, request without X-Api-Key",
             location_api_keys_auth: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "LOCATION api_keys_auth, request with the right X-Api-Key",
             location_api_keys_auth: true, request_is_authorized: true, ..NO_SETUP },
        [SERVED, SERVED, SERVED, SERVED, SERVED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT google_auth, request without a session",
             endpoint_google_auth: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
    (Setup { name: "ENDPOINT allowed_users, request without an identity",
             endpoint_allowed_users: true, ..NO_SETUP },
        [REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]),
];

const NO_SETUP: Setup = Setup {
    name: "",
    location_list: None,
    location_list_is_not_declared: false,
    another_endpoint_uses_the_list: false,
    endpoint_list: None,
    endpoint_list_is_not_declared: false,
    location_countries: None,
    location_countries_are_not_declared: false,
    endpoint_countries: None,
    endpoint_countries_are_not_declared: false,
    location_api_keys_auth: false,
    endpoint_google_auth: false,
    endpoint_allowed_users: false,
    request_is_authorized: false,
};

/// A country list with a code which is not a country does not load: a typo must not quietly
/// keep a country out. (A list which is not declared loads, and lets nobody in: see [`TABLE`].)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_country_list_with_a_code_which_is_not_a_country_does_not_compile() {
    for endpoint in [Endpoint::Http, Endpoint::Https2OverH2, Endpoint::Tcp] {
        let port = free_port().await;
        let proxy_pass_to = endpoint.proxy_pass_to(free_port().await);
        let endpoint_type = endpoint.type_name();

        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n      whitelisted_country: typo\n    locations:\n    - proxy_pass_to: {proxy_pass_to}\ncountry_white_lists:\n  typo:\n  - UA\n  - XX\n"
        );

        let err = try_apply_settings(&yaml)
            .await
            .expect_err(&format!("the settings compile:\n{yaml}"));

        assert!(
            err.contains("country_white_lists.typo: 'XX' is not a country code"),
            "{endpoint_type}: {err}\n{yaml}"
        );
    }
}

/// A list which was declared, and is not any more after a reload, lets nobody in: what it held
/// does not stay in the live configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_taken_out_of_the_settings_lets_nobody_in_any_more() {
    let port = free_port().await;
    let list_id = unique_id("taken_out");
    let host_header = format!("localhost:{port}");

    // Each step with an upstream of its own: what one counts is of that step alone.
    let host = |upstream_port: u16| {
        format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: http\n      whitelisted_ip: {list_id}\n    locations:\n    - proxy_pass_to: http://127.0.0.1:{upstream_port}\n"
        )
    };

    let upstream = Upstream::start().await;
    apply_settings(&format!(
        "{}ip_white_lists:\n  {list_id}:\n  - \"127.0.0.1\"\n",
        host(upstream.port)
    ))
    .await;
    serve(port);

    let reply = send(Client::PlainHttp1, port, "localhost", &host_header, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;
    assert!(outcome.served(), "declared: {}", outcome.verdict());

    let upstream = Upstream::start().await;
    apply_settings(&host(upstream.port)).await;

    let reply = send(Client::PlainHttp1, port, "localhost", &host_header, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;
    assert!(outcome.refused(), "taken out: {}", outcome.verdict());
}

/// Probes every cell of [`TABLE`], prints what happened and then compares.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_settings_by_endpoint_type() {
    my_tls::install_default_crypto_providers();

    let mut mismatches = Vec::new();

    println!();
    println!("client address: 127.0.0.1");
    println!(
        "CLIENT_IS_NOT_LISTED = {CLIENT_IS_NOT_LISTED:?}   CLIENT_IS_LISTED = {CLIENT_IS_LISTED:?}"
    );

    for (setup, expected) in TABLE {
        println!();
        println!("=== {} ===", setup.name);

        for (endpoint, expected) in ENDPOINTS.iter().zip(expected.iter()) {
            let Some(expected) = expected else {
                continue;
            };

            let outcome = probe(*endpoint, setup).await;

            println!("  {:<24} {}", endpoint.column(), outcome.verdict());

            let as_expected = if expected.is_served() {
                outcome.served()
            } else {
                outcome.refused()
            };

            if !as_expected {
                mismatches.push(format!(
                    "[{}] on {}: expected {:?}, got {}\n{:#?}",
                    setup.name,
                    endpoint.column(),
                    expected,
                    outcome.verdict(),
                    outcome
                ));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} cell(s) differ from the table:\n\n{}",
        mismatches.len(),
        mismatches.join("\n\n")
    );
}

// ---------------------------------------------------------------------------------------------
// A drop location is as if nothing were here
// ---------------------------------------------------------------------------------------------

/// An access setting of the endpoint which answers a request it refuses - with a status, a
/// sign-in page - and the endpoint types it answers on (on others it is refused by the TLS
/// handshake, or the endpoint serves nobody).
struct AnsweringGuard {
    name: &'static str,
    endpoints: &'static [Endpoint],
}

const ANSWERING_GUARDS: &[AnsweringGuard] = &[
    AnsweringGuard {
        name: "api_keys_auth",
        endpoints: &HTTP_ENDPOINTS,
    },
    AnsweringGuard {
        name: "allowed_users",
        endpoints: &HTTP_ENDPOINTS,
    },
    AnsweringGuard {
        name: "google_auth",
        endpoints: &[
            Endpoint::Https,
            Endpoint::Https2OverH2,
            Endpoint::Https2OverHttp1,
        ],
    },
    // The endpoint's own lists refuse a TLS connection at its handshake: on a plain one they
    // are checked by the request.
    AnsweringGuard {
        name: "whitelisted_ip",
        endpoints: &[Endpoint::Http, Endpoint::Http2],
    },
    AnsweringGuard {
        name: "whitelisted_country",
        endpoints: &[Endpoint::Http, Endpoint::Http2],
    },
];

/// `guard` on the endpoint, and a location `/` which is a drop location - or, `drop` being
/// `false`, which proxies to the upstream.
fn guarded_drop_yaml(
    endpoint: Endpoint,
    guard: &str,
    drop: bool,
    port: u16,
    upstream_port: u16,
) -> String {
    let id = unique_id("drop");

    let (endpoint_line, section) = match guard {
        "api_keys_auth" => (
            format!("      api_keys_auth: {id}_keys\n"),
            format!("api_keys:\n  {id}_keys:\n  - \"{LOCATION_TOKEN}\"\n"),
        ),
        "allowed_users" => (
            format!("      allowed_users: {id}_users\n"),
            format!("allowed_users:\n  {id}_users:\n  - someone@example.com\n"),
        ),
        "google_auth" => (
            format!("      google_auth: {id}_g_auth\n"),
            format!(
                "g_auth:\n  {id}_g_auth:\n    client_id: test-client-id\n    client_secret: test-client-secret\n    whitelisted_domains: example.com\n"
            ),
        ),
        "whitelisted_ip" => (
            format!("      whitelisted_ip: {id}_ips\n"),
            format!("ip_white_lists:\n  {id}_ips:{}", yaml_list_value(CLIENT_IS_NOT_LISTED)),
        ),
        "whitelisted_country" => (
            format!("      whitelisted_country: {id}_countries\n"),
            format!(
                "country_white_lists:\n  {id}_countries:{}",
                yaml_list_value(CLIENT_COUNTRY_IS_NOT_LISTED)
            ),
        ),
        other => panic!("no such guard: {other}"),
    };

    let location = if drop {
        "      proxy_pass_to: drop\n".to_string()
    } else {
        format!(
            "      proxy_pass_to: {}\n",
            endpoint.proxy_pass_to(upstream_port)
        )
    };

    format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n{endpoint_line}    locations:\n    - path: /\n{location}{section}",
        endpoint_type = endpoint.type_name(),
    )
}

async fn probe_guarded(endpoint: Endpoint, guard: &str, drop: bool) -> Outcome {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    let yaml = guarded_drop_yaml(endpoint, guard, drop, port, upstream.port);

    apply_settings(&yaml).await;
    serve(port);

    let reply = send(
        endpoint.client(),
        port,
        "localhost",
        &format!("localhost:{port}"),
        &[],
    )
    .await;

    let mut outcome = Outcome::new(reply, &upstream).await;
    outcome.settings = yaml;
    outcome
}

/// A location `/` with a `whitelisted_ip` the client is not in.
async fn probe_location_ip_list(endpoint: Endpoint) -> Outcome {
    let upstream = Upstream::start().await;
    let port = free_port().await;
    let id = unique_id("refusal");

    let yaml = format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n    locations:\n    - path: /\n      proxy_pass_to: {to}\n      whitelisted_ip: {id}_ips\nip_white_lists:\n  {id}_ips:{list}",
        endpoint_type = endpoint.type_name(),
        to = endpoint.proxy_pass_to(upstream.port),
        list = yaml_list_value(CLIENT_IS_NOT_LISTED),
    );

    apply_settings(&yaml).await;
    serve(port);

    let reply = send(
        endpoint.client(),
        port,
        "localhost",
        &format!("localhost:{port}"),
        &[],
    )
    .await;

    let mut outcome = Outcome::new(reply, &upstream).await;
    outcome.settings = yaml;
    outcome
}

/// A request refused by an IP allow-list - of the location, or of a plain endpoint (a TLS one
/// refuses at the handshake) - gets the page a refused api key gets: `Unauthorized access`, with
/// neither the reason nor an address on it. A page which says `Restricted by IP`, or shows the
/// address the endpoint listens on, tells whoever tries where to break in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_by_an_ip_list_tells_neither_why_nor_where() {
    my_tls::install_default_crypto_providers();

    let mut mismatches = Vec::new();

    for endpoint in [
        Endpoint::Http,
        Endpoint::Https,
        Endpoint::Http2,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let key_refused = probe_guarded(endpoint, "api_keys_auth", false).await;

        let mut refused_by = vec![(
            "the location's whitelisted_ip",
            probe_location_ip_list(endpoint).await,
        )];

        if matches!(endpoint, Endpoint::Http | Endpoint::Http2) {
            refused_by.push((
                "the endpoint's whitelisted_ip",
                probe_guarded(endpoint, "whitelisted_ip", false).await,
            ));
        }

        for (guard, refused) in refused_by {
            let tells = ["Restricted", "IP", "0.0.0.0", "127.0.0.1", "localhost"]
                .into_iter()
                .find(|word| refused.body.contains(word));

            if refused.status != Some(401)
                || !refused.body.contains("Unauthorized access")
                || tells.is_some()
                || refused.body != key_refused.body
            {
                mismatches.push(format!(
                    "[{guard}] on {}: tells {tells:?}, the page of a refused key is {:?}\n{refused:#?}",
                    endpoint.column(),
                    key_refused.body,
                ));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} case(s) went wrong:\n\n{}",
        mismatches.len(),
        mismatches.join("\n\n")
    );
}

/// A request of a drop location gets nothing - no status, no sign-in page: the connection is
/// closed, as if nothing were behind it. Whatever else guards the endpoint is not asked first: an
/// answer of it would tell that something is here, worth breaking into. The same request to a
/// location which is not a drop location IS answered by the guard - which is what makes the
/// silence of the drop location mean something.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_location_answers_nothing_whatever_else_guards_the_endpoint() {
    my_tls::install_default_crypto_providers();

    let mut mismatches = Vec::new();

    for guard in ANSWERING_GUARDS {
        for endpoint in guard.endpoints {
            let answered = probe_guarded(*endpoint, guard.name, false).await;

            if answered.status.is_none() || !answered.upstream_requests.is_empty() {
                mismatches.push(format!(
                    "[{}] on {}, no drop location: the guard is expected to answer, got {}\n{:#?}",
                    guard.name,
                    endpoint.column(),
                    answered.verdict(),
                    answered
                ));
            }

            let dropped = probe_guarded(*endpoint, guard.name, true).await;

            println!(
                "  {:<20} {:<24} guard: {}  drop: {}",
                guard.name,
                endpoint.column(),
                answered.verdict(),
                dropped.verdict()
            );

            if dropped.status.is_some() || !dropped.upstream_requests.is_empty() {
                mismatches.push(format!(
                    "[{}] on {}: a drop location is expected to answer nothing, got {}\n{:#?}",
                    guard.name,
                    endpoint.column(),
                    dropped.verdict(),
                    dropped
                ));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} case(s) went wrong:\n\n{}",
        mismatches.len(),
        mismatches.join("\n\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Which pipeline serves a request is decided by the vhost the CONNECTION was opened for
// ---------------------------------------------------------------------------------------------

/// `https` and `https2` endpoints may share a port. A connection is handed to the pipeline of
/// the endpoint its SNI names, and that pipeline then routes every request by `Host`. So a
/// location whitelist of an `https2` endpoint - enforced when the endpoint is reached directly -
/// is not enforced for a request which arrives over a connection opened for an `https`
/// neighbour.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https2_location_whitelist_holds_over_a_connection_opened_for_an_https_neighbour() {
    my_tls::install_default_crypto_providers();

    let upstream = Upstream::start().await;
    let neighbour_upstream = Upstream::start().await;
    let port = free_port().await;
    let other_port = free_port().await;
    let list_id = unique_id("crossvhost");

    // `list-loader` is there to have the list loaded, so that the refusals below are the list at
    // work and not a list which was never loaded.
    let yaml = format!(
        r#"hosts:
  guarded.test:{port}:
    endpoint:
      type: https2
    locations:
    - proxy_pass_to: http://127.0.0.1:{guarded_upstream}
      whitelisted_ip: {list_id}
  open.test:{port}:
    endpoint:
      type: https
    locations:
    - proxy_pass_to: http://127.0.0.1:{neighbour_upstream}
  list-loader.test:{other_port}:
    endpoint:
      type: http
      whitelisted_ip: {list_id}
    locations:
    - proxy_pass_to: http://127.0.0.1:{neighbour_upstream}
ip_white_lists:
  {list_id}:
{list}"#,
        guarded_upstream = upstream.port,
        neighbour_upstream = neighbour_upstream.port,
        list = yaml_list(CLIENT_IS_NOT_LISTED),
    );

    println!("--- settings ---\n{yaml}");

    apply_settings(&yaml).await;
    serve(port);

    let guarded_host = format!("guarded.test:{port}");

    // Reached directly, over h2 and over http/1.1: refused, the upstream is not reached.
    for client in [Client::TlsH2, Client::TlsHttp1] {
        let reply = send(client, port, "guarded.test", &guarded_host, &[]).await;
        let outcome = Outcome::new(reply, &upstream).await;
        println!("SNI guarded.test, {client:?}: {}", outcome.verdict());
        assert!(outcome.refused(), "{outcome:#?}");
        assert_eq!(outcome.status, Some(401), "{outcome:#?}");
    }

    // The same request, over a connection opened for the https neighbour: refused as well.
    let reply = send(Client::TlsHttp1, port, "open.test", &guarded_host, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;
    println!("SNI open.test, Host {guarded_host}: {}", outcome.verdict());
    assert!(outcome.refused(), "{outcome:#?}");
    assert_eq!(outcome.status, Some(401), "{outcome:#?}");
    assert_eq!(neighbour_upstream.requests().len(), 0);
}

/// The other way round: a location whitelist of an `https` endpoint, which is not enforced when
/// the endpoint is reached directly, is enforced for a request which arrives over a connection
/// opened for an `https2` neighbour - it is the hyper path which serves it then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_location_whitelist_is_enforced_over_a_connection_opened_for_an_https2_neighbour() {
    my_tls::install_default_crypto_providers();

    let upstream = Upstream::start().await;
    let neighbour_upstream = Upstream::start().await;
    let port = free_port().await;
    let other_port = free_port().await;
    let list_id = unique_id("crossvhost2");

    let yaml = format!(
        r#"hosts:
  guarded.test:{port}:
    endpoint:
      type: https
    locations:
    - proxy_pass_to: http://127.0.0.1:{guarded_upstream}
      whitelisted_ip: {list_id}
  open.test:{port}:
    endpoint:
      type: https2
    locations:
    - proxy_pass_to: http://127.0.0.1:{neighbour_upstream}
  list-loader.test:{other_port}:
    endpoint:
      type: http
      whitelisted_ip: {list_id}
    locations:
    - proxy_pass_to: http://127.0.0.1:{neighbour_upstream}
ip_white_lists:
  {list_id}:
{list}"#,
        guarded_upstream = upstream.port,
        neighbour_upstream = neighbour_upstream.port,
        list = yaml_list(CLIENT_IS_NOT_LISTED),
    );

    println!("--- settings ---\n{yaml}");

    apply_settings(&yaml).await;
    serve(port);

    let guarded_host = format!("guarded.test:{port}");

    // Reached directly: refused.
    let reply = send(Client::TlsHttp1, port, "guarded.test", &guarded_host, &[]).await;
    let outcome = Outcome::new(reply, &upstream).await;
    println!("SNI guarded.test: {}", outcome.verdict());
    assert!(outcome.refused(), "{outcome:#?}");
    assert_eq!(outcome.status, Some(401), "{outcome:#?}");

    // Over a connection opened for the https2 neighbour: refused.
    let before = upstream.requests().len();
    for client in [Client::TlsH2, Client::TlsHttp1] {
        let reply = send(client, port, "open.test", &guarded_host, &[]).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        println!(
            "SNI open.test, {client:?}, Host {guarded_host}: status {:?}, upstream requests {}",
            reply.status,
            upstream.requests().len() - before
        );
        assert_eq!(reply.status, Some(401), "{reply:#?}");
        assert_eq!(upstream.requests().len(), before);
    }
}

// ---------------------------------------------------------------------------------------------
// Every kind of location
// ---------------------------------------------------------------------------------------------

/// What a location with its own whitelist serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocationKind {
    /// `proxy_pass_to: static` with a body.
    Static,
    /// A folder of local files.
    Files,
    /// `proxy_pass_to: dynamic`: the client names the upstream in `proxy-to` - the README tells to
    /// guard such a location with `api_keys_auth` / `google_auth` / `whitelisted_ip`.
    Dynamic,
    /// An http upstream, asked for a websocket upgrade: the h1 pipeline hands that to a tunnel of
    /// its own (`run_ws_tunnel`).
    WebSocketUpgrade,
}

const STATIC_CONTENT: &str = "<p>the static content of the location</p>";
const FILE_CONTENT: &str = "the content of a file in the folder of the location";

/// A folder for a files location, with `secret.txt` in it. Removed when the test ends.
struct FolderWithAFile {
    path: std::path::PathBuf,
}

impl FolderWithAFile {
    fn create() -> Self {
        let path = std::env::temp_dir().join(unique_id("mrp-location-files"));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("secret.txt"), FILE_CONTENT).unwrap();
        Self { path }
    }
}

impl Drop for FolderWithAFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The h1 pipeline serves static content, local files, a dynamic upstream and a websocket upgrade
/// each on a branch of its own. None of them looks at the location's whitelist either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn location_whitelist_by_location_kind() {
    my_tls::install_default_crypto_providers();

    let folder = FolderWithAFile::create();

    let mut mismatches = Vec::new();

    for kind in [
        LocationKind::Static,
        LocationKind::Files,
        LocationKind::Dynamic,
        LocationKind::WebSocketUpgrade,
    ] {
        for (list_name, list) in [
            ("client NOT listed", CLIENT_IS_NOT_LISTED),
            ("client listed    ", CLIENT_IS_LISTED),
        ] {
            println!();
            println!("=== {kind:?} location with its own whitelisted_ip, {list_name} ===");

            for endpoint in [
                Endpoint::Http,
                Endpoint::Https,
                Endpoint::Http2,
                Endpoint::Https2OverH2,
                Endpoint::Https2OverHttp1,
            ] {
                // An `Upgrade` header does not exist in h2.
                if kind == LocationKind::WebSocketUpgrade
                    && matches!(endpoint.client(), Client::PlainH2 | Client::TlsH2)
                {
                    continue;
                }

                let upstream = Upstream::start().await;
                let port = free_port().await;
                let other_port = free_port().await;
                let list_id = unique_id("kind");
                let upstream_url = format!("http://127.0.0.1:{}", upstream.port);

                let location = match kind {
                    LocationKind::Static => format!(
                        "    - proxy_pass_to: static\n      content_type: text/html\n      body: \"{STATIC_CONTENT}\"\n"
                    ),
                    LocationKind::Files => format!(
                        "    - proxy_pass_to: {}\n      default_file: secret.txt\n",
                        folder.path.to_str().unwrap()
                    ),
                    LocationKind::Dynamic => "    - proxy_pass_to: dynamic\n".to_string(),
                    LocationKind::WebSocketUpgrade => {
                        format!("    - proxy_pass_to: {upstream_url}\n")
                    }
                };

                // `list-loader` has the list loaded, so that a refusal is the list at work.
                let yaml = format!(
                    "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n    locations:\n{location}      whitelisted_ip: {list_id}\n  list-loader.test:{other_port}:\n    endpoint:\n      type: http\n      whitelisted_ip: {list_id}\n    locations:\n    - proxy_pass_to: {upstream_url}\nip_white_lists:\n  {list_id}:\n{list}",
                    endpoint_type = endpoint.type_name(),
                    list = yaml_list(list),
                );

                apply_settings(&yaml).await;
                serve(port);

                let headers: Vec<(&str, &str)> = match kind {
                    LocationKind::Static | LocationKind::Files => vec![],
                    LocationKind::Dynamic => vec![("proxy-to", upstream_url.as_str())],
                    LocationKind::WebSocketUpgrade => vec![
                        ("connection", "Upgrade"),
                        ("upgrade", "websocket"),
                        ("sec-websocket-version", "13"),
                        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ],
                };

                let reply = send(
                    endpoint.client(),
                    port,
                    "localhost",
                    &format!("localhost:{port}"),
                    &headers,
                )
                .await;

                let outcome = Outcome::new(reply, &upstream).await;

                // The upstream here is a plain http one: it answers an upgrade request with its
                // usual 200, which is all it takes to see that the request was handed to it.
                let got_the_content = match kind {
                    LocationKind::Static => {
                        outcome.status == Some(200) && outcome.body == STATIC_CONTENT
                    }
                    LocationKind::Files => {
                        outcome.status == Some(200) && outcome.body == FILE_CONTENT
                    }
                    LocationKind::Dynamic => outcome.served(),
                    LocationKind::WebSocketUpgrade => {
                        outcome.served()
                            && outcome.upstream_requests[0].contains("upgrade: websocket")
                    }
                };

                let refused = outcome.status == Some(401)
                    && outcome.upstream_requests.is_empty()
                    && !outcome.body.contains(STATIC_CONTENT)
                    && !outcome.body.contains(FILE_CONTENT);

                println!(
                    "  {:<24} {}  status {:?}, requests at the upstream: {}",
                    endpoint.column(),
                    if got_the_content {
                        "GOT THE CONTENT"
                    } else if refused {
                        "REFUSED        "
                    } else {
                        "UNCLEAR        "
                    },
                    outcome.status,
                    outcome.upstream_requests.len()
                );

                // A listed client is served everywhere, one which is not listed nowhere.
                let as_expected = if list == CLIENT_IS_LISTED {
                    got_the_content
                } else {
                    refused
                };

                if !as_expected {
                    mismatches.push(format!(
                        "{kind:?}, {list_name}, {}:\n{yaml}\n{outcome:#?}",
                        endpoint.column()
                    ));
                }
            }
        }
    }

    println!();

    assert!(
        mismatches.is_empty(),
        "{} probe(s) went another way:\n\n{}",
        mismatches.len(),
        mismatches.join("\n\n")
    );
}

// ---------------------------------------------------------------------------------------------
// A location's modify_http_headers
// ---------------------------------------------------------------------------------------------

/// Not an access setting, but the same two paths: `modify_http_headers` of a location is applied
/// by both of them - what it adds to a request and to a response, and what it removes from a
/// request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn location_modify_http_headers_by_endpoint_type() {
    my_tls::install_default_crypto_providers();

    let mut seen = Vec::new();

    for endpoint in [
        Endpoint::Http,
        Endpoint::Https,
        Endpoint::Http2,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let upstream = Upstream::start().await;
        let port = free_port().await;

        let yaml = format!(
            r#"hosts:
  localhost:{port}:
    endpoint:
      type: {endpoint_type}
    locations:
    - proxy_pass_to: http://127.0.0.1:{upstream_port}
      modify_http_headers:
        add:
          request:
          - name: x-added-by-location
            value: "yes"
          response:
          - name: x-response-added-by-location
            value: "yes"
        remove:
          request:
          - x-secret-from-client
"#,
            endpoint_type = endpoint.type_name(),
            upstream_port = upstream.port,
        );

        apply_settings(&yaml).await;
        serve(port);

        let reply = send(
            endpoint.client(),
            port,
            "localhost",
            &format!("localhost:{port}"),
            &[("x-secret-from-client", "do-not-forward")],
        )
        .await;
        let outcome = Outcome::new(reply, &upstream).await;
        assert!(outcome.served(), "{outcome:#?}");

        let request = outcome.upstream_requests[0].as_str();
        let added = request.contains("x-added-by-location: yes");
        let removed = !request.contains("x-secret-from-client");
        let response_added = outcome
            .response_headers
            .contains("x-response-added-by-location: yes");

        println!(
            "  {:<24} request header added: {:<5} request header removed: {:<5} response header added: {}",
            endpoint.column(),
            added,
            removed,
            response_added
        );

        seen.push((endpoint, added, removed, response_added));
    }

    assert_eq!(
        seen,
        vec![
            (Endpoint::Http, true, true, true),
            (Endpoint::Https, true, true, true),
            (Endpoint::Http2, true, true, true),
            (Endpoint::Https2OverH2, true, true, true),
            (Endpoint::Https2OverHttp1, true, true, true),
        ]
    );
}

/// A header `modify_http_headers` adds is the proxy's word, never the client's. With no client
/// certificate and no Google cookie `${CLIENT_CERT_CN}` is empty: the header is not written,
/// and the one of that name the client sent is dropped too - otherwise the upstream would read
/// a user name the client made up. A header with a value replaces the client's, not joins it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_the_settings_add_is_never_taken_from_the_client() {
    my_tls::install_default_crypto_providers();

    let mut seen = Vec::new();

    for endpoint in [
        Endpoint::Http,
        Endpoint::Https,
        Endpoint::Http2,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let upstream = Upstream::start().await;
        let port = free_port().await;

        let yaml = format!(
            r#"hosts:
  localhost:{port}:
    endpoint:
      type: {endpoint_type}
    locations:
    - proxy_pass_to: http://127.0.0.1:{upstream_port}
      modify_http_headers:
        add:
          request:
          - name: x-user
            value: ${{CLIENT_CERT_CN}}
          - name: x-proxy-says
            value: "the proxy"
"#,
            endpoint_type = endpoint.type_name(),
            upstream_port = upstream.port,
        );

        apply_settings(&yaml).await;
        serve(port);

        let reply = send(
            endpoint.client(),
            port,
            "localhost",
            &format!("localhost:{port}"),
            &[("x-user", "admin"), ("x-proxy-says", "the client")],
        )
        .await;
        let outcome = Outcome::new(reply, &upstream).await;
        assert!(outcome.served(), "{outcome:#?}");

        let request = outcome.upstream_requests[0].to_ascii_lowercase();
        let user_dropped = !request.contains("x-user") && !request.contains("admin");
        let value_replaced = request.matches("x-proxy-says").count() == 1
            && request.contains("x-proxy-says: the proxy");

        println!(
            "  {:<24} client x-user dropped: {:<5} client header replaced: {}",
            endpoint.column(),
            user_dropped,
            value_replaced
        );

        seen.push((endpoint, user_dropped, value_replaced));
    }

    assert_eq!(
        seen,
        vec![
            (Endpoint::Http, true, true),
            (Endpoint::Https, true, true),
            (Endpoint::Http2, true, true),
            (Endpoint::Https2OverH2, true, true),
            (Endpoint::Https2OverHttp1, true, true),
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// X-Forwarded-User, X-Forwarded-ClientCertId
// ---------------------------------------------------------------------------------------------

/// What a client sends to pass itself off as somebody: the headers, and the spelling of each a
/// CGI-style server (PHP, WSGI, Rack) reads as the same `HTTP_X_FORWARDED_USER`.
const FORGED_BY_THE_CLIENT: &[(&str, &str)] = &[
    ("x-forwarded-user", "forged-by-the-client"),
    ("x_forwarded_user", "forged-by-the-client"),
    ("x-forwarded-clientcertid", "forged-by-the-client"),
    ("x_forwarded_clientcertid", "forged-by-the-client"),
];

/// A request of nobody - no client certificate, no Google sign-in - reaches the upstream with no
/// `X-Forwarded-User` and no `X-Forwarded-ClientCertId`, whatever the client or the settings put
/// under those names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x_forwarded_user_of_a_request_of_nobody_is_not_sent() {
    my_tls::install_default_crypto_providers();

    let endpoints = [
        Endpoint::Http,
        Endpoint::Https,
        Endpoint::Http2,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ];

    let mut seen = Vec::new();

    for endpoint in endpoints {
        let sent = forwarded_user_probe(endpoint, "", "", &[], None).await;
        println!("  {:<24} {sent:?}", endpoint.column());
        seen.push((endpoint, sent));
    }

    assert_eq!(
        seen,
        endpoints.map(|endpoint| (endpoint, Vec::new())).to_vec()
    );
}

/// On an endpoint with `google_auth` the header is the email of the request's sign-in - the only
/// one, whatever the client or the settings put under that name. A sign-in is no certificate: no
/// `X-Forwarded-ClientCertId` goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x_forwarded_user_is_the_email_of_a_google_sign_in() {
    my_tls::install_default_crypto_providers();

    const EMAIL: &str = "someone@example.com";

    let endpoints = [
        Endpoint::Https,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ];

    let mut seen = Vec::new();

    for endpoint in endpoints {
        let id = unique_id("forwarded_user");
        let cookie = format!(
            "{}={}",
            crate::consts::AUTHORIZED_COOKIE_NAME,
            crate::google_auth::token::generate(&format!("{id}_g_auth"), EMAIL)
        );

        let sent = forwarded_user_probe(
            endpoint,
            &format!("      google_auth: {id}_g_auth\n"),
            &format!(
                "g_auth:\n  {id}_g_auth:\n    client_id: test-client-id\n    client_secret: test-client-secret\n    whitelisted_domains: example.com\n"
            ),
            &[("cookie", cookie.as_str())],
            None,
        )
        .await;

        println!("  {:<24} {sent:?}", endpoint.column());
        seen.push((endpoint, sent));
    }

    let expected = vec![format!("x-forwarded-user: {EMAIL}")];

    assert_eq!(
        seen,
        endpoints
            .map(|endpoint| (endpoint, expected.clone()))
            .to_vec()
    );
}

/// The sign-in of `google_auth` is between the client and the proxy: the upstream gets the other
/// cookies of the client and not this one, whether they come in one `Cookie` header or - as
/// browsers send them over h2 - in several, and the sign-in is found in any of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upstream_gets_every_cookie_but_the_google_sign_in() {
    my_tls::install_default_crypto_providers();

    let mut seen = Vec::new();

    for endpoint in [
        Endpoint::Https,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let id = unique_id("sign_in_cookie");
        let g_auth_id = format!("{id}_g_auth");

        let sign_in = format!(
            "{}={}",
            crate::consts::AUTHORIZED_COOKIE_NAME,
            crate::google_auth::token::generate(&g_auth_id, "someone@example.com")
        );

        let in_one_header = format!("theme=dark; {sign_in}; lang=en");

        let mut requests = vec![
            vec![("cookie", in_one_header.as_str())],
            vec![("cookie", sign_in.as_str())],
        ];

        if endpoint == Endpoint::Https2OverH2 {
            requests.push(vec![
                ("cookie", "theme=dark"),
                ("cookie", sign_in.as_str()),
                ("cookie", "lang=en"),
            ]);
        }

        let upstream = Upstream::start().await;
        let port = free_port().await;

        apply_settings(&format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n      google_auth: {g_auth_id}\n    locations:\n    - proxy_pass_to: {proxy_pass_to}\ng_auth:\n  {g_auth_id}:\n    client_id: test-client-id\n    client_secret: test-client-secret\n    whitelisted_domains: example.com\n",
            endpoint_type = endpoint.type_name(),
            proxy_pass_to = endpoint.proxy_pass_to(upstream.port),
        ))
        .await;
        serve(port);

        for headers in &requests {
            let reply = send(
                endpoint.client(),
                port,
                "localhost",
                &format!("localhost:{port}"),
                headers,
            )
            .await;

            assert_eq!(reply.status, Some(200), "{endpoint:?}: {reply:?}");
        }

        let cookies: Vec<Vec<String>> = upstream
            .requests()
            .iter()
            .map(|request| {
                request
                    .lines()
                    .filter(|line| line.starts_with("cookie:"))
                    .map(str::to_string)
                    .collect()
            })
            .collect();

        println!("  {:<24} {cookies:?}", endpoint.column());
        seen.push(cookies);
    }

    let in_one_header = vec!["cookie: theme=dark; lang=en".to_string()];
    let in_several = vec![
        "cookie: theme=dark".to_string(),
        "cookie: lang=en".to_string(),
    ];

    assert_eq!(
        seen,
        [
            vec![in_one_header.clone(), vec![]],
            vec![in_one_header.clone(), vec![], in_several],
            vec![in_one_header, vec![]],
        ]
    );
}

/// On an endpoint with `client_certificate_ca` the header is the CN of the certificate its ca
/// verified, and `X-Forwarded-ClientCertId` its serial (the id ca-api gives it) - the only ones,
/// whatever the client or the settings put under those names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x_forwarded_user_and_clientcertid_are_the_cn_and_serial_of_a_client_certificate() {
    my_tls::install_default_crypto_providers();

    const CN: &str = "forwarded-user-test-client";
    const SERIAL: u64 = 42;

    let certificate = ClientCertificate::issue(CN, SERIAL).await;

    let endpoints = [
        Endpoint::Https,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ];

    let mut seen = Vec::new();

    for endpoint in endpoints {
        let sent = forwarded_user_probe(
            endpoint,
            &format!("      client_certificate_ca: {}\n", certificate.ca_id),
            &format!("client_certificate_ca:\n- id: {}\n", certificate.ca_id),
            &[],
            Some(&certificate),
        )
        .await;

        println!("  {:<24} {sent:?}", endpoint.column());
        seen.push((endpoint, sent));
    }

    let expected = vec![
        format!("x-forwarded-clientcertid: {SERIAL}"),
        format!("x-forwarded-user: {CN}"),
    ];

    assert_eq!(
        seen,
        endpoints
            .map(|endpoint| (endpoint, expected.clone()))
            .to_vec()
    );
}

/// A CN is whatever the ca wrote. One with a line break in it is no name a header can carry: the
/// upstream gets neither a part of it nor another header, and the request is served as one of nobody
/// - of the user `modify_http_headers` puts into a header of its own too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cn_which_can_not_be_in_a_header_is_not_sent() {
    my_tls::install_default_crypto_providers();

    let certificate = ClientCertificate::issue("admin\r\nX-Added: by-the-cn", 43).await;

    for endpoint in [
        Endpoint::Https,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let upstream = Upstream::start().await;
        let port = free_port().await;

        let user = "- name: x-user\n            value: ${CLIENT_CERT_CN}";
        let yaml = format!(
            r#"hosts:
  localhost:{port}:
    endpoint:
      type: {endpoint_type}
      client_certificate_ca: {ca_id}
    locations:
    - proxy_pass_to: http://127.0.0.1:{upstream_port}
      modify_http_headers:
        add:
          request:
          {user}
          response:
          {user}
client_certificate_ca:
- id: {ca_id}
"#,
            endpoint_type = endpoint.type_name(),
            ca_id = certificate.ca_id,
            upstream_port = upstream.port,
        );

        apply_settings(&yaml).await;
        serve(port);

        let reply = send_with_certificate(
            endpoint.client(),
            port,
            "localhost",
            &format!("localhost:{port}"),
            &[],
            Some(&certificate),
        )
        .await;

        let outcome = Outcome::new(reply, &upstream).await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");

        let request = outcome.upstream_requests[0].to_ascii_lowercase();
        let response = outcome.response_headers.to_ascii_lowercase();
        for header in ["x-user", "x-forwarded-user", "x-added", "admin"] {
            assert!(!request.contains(header), "{endpoint:?}: {request}");
            assert!(!response.contains(header), "{endpoint:?}: {response}");
        }
        assert!(
            request.contains("x-forwarded-clientcertid: 43"),
            "{request}"
        );
    }
}

/// The h1 pipeline passes a head on as the client wrote it, so a client can spell the header in
/// ways a lenient upstream still reads as it. `_` for `-` is a name of its own: the request is
/// served, without it. Whitespace before the colon, or a folded line, is no header line at all:
/// the request is refused, as nginx refuses it, and nothing of it reaches the upstream. (hyper
/// refuses such a head itself, so only this path is probed.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x_forwarded_user_spelled_to_slip_through_does_not_reach_the_upstream() {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    apply_settings(&forwarded_user_yaml(
        Endpoint::Http,
        port,
        upstream.port,
        "",
        "",
    ))
    .await;
    serve(port);

    /// The answer to a `GET /` with `lines` among its headers: up to the body of the upstream,
    /// or up to the close.
    async fn answer(port: u16, lines: &str) -> String {
        let mut stream = connect(port).await;
        let request = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n{lines}\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut response = Vec::new();
        let read_until_the_body = async {
            let mut buffer = [0u8; 4096];
            while !String::from_utf8_lossy(&response).contains(UPSTREAM_BODY) {
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                response.extend_from_slice(&buffer[..read]);
            }
        };
        let _ = tokio::time::timeout(TIMEOUT, read_until_the_body).await;

        String::from_utf8_lossy(&response).to_string()
    }

    let lines = concat!(
        "X-Other: kept\r\n",
        "X_Forwarded_User: underscored\r\n",
        "X_Forwarded_ClientCertId: underscored\r\n",
    );
    let response = answer(port, lines).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let requests = upstream.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(!requests[0].contains("underscored"), "{}", requests[0]);
    assert_eq!(forwarded_user_lines(&requests[0]), Vec::<String>::new());
    assert!(requests[0].contains("x-other: kept"), "{}", requests[0]);

    for lines in [
        "X-Forwarded-User : spaced\r\n",
        "X-Forwarded-User\t: tabbed\r\n",
        "X-Other: kept\r\n X-Forwarded-User: folded\r\n",
        "X-Forwarded-ClientCertId : spaced\r\n",
        "X-Other: kept\r\n X-Forwarded-ClientCertId: folded\r\n",
    ] {
        let response = answer(port, lines).await;
        assert!(
            !response.starts_with("HTTP/1.1 200"),
            "{lines:?}: {response}"
        );
    }

    assert_eq!(upstream.requests().len(), 1, "{:?}", upstream.requests());
}

/// An endpoint of `endpoint`'s type in front of the upstream, with `endpoint_lines` added to it,
/// whose location tries to set `X-Forwarded-User` and `X-Forwarded-ClientCertId` from the settings;
/// `sections` go after `hosts`.
fn forwarded_user_yaml(
    endpoint: Endpoint,
    port: u16,
    upstream_port: u16,
    endpoint_lines: &str,
    sections: &str,
) -> String {
    format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n{endpoint_lines}    locations:\n    - proxy_pass_to: http://127.0.0.1:{upstream_port}\n      modify_http_headers:\n        add:\n          request:\n          - name: X-Forwarded-User\n            value: forged-by-the-settings\n          - name: X-Forwarded-ClientCertId\n            value: forged-by-the-settings\n{sections}",
        endpoint_type = endpoint.type_name(),
    )
}

/// One request to an endpoint set up by [`forwarded_user_yaml`]: `headers` and
/// [`FORGED_BY_THE_CLIENT`] in it, `certificate` presented in the TLS handshake. Returns the
/// `X-Forwarded-User` and `X-Forwarded-ClientCertId` headers the upstream got, sorted.
async fn forwarded_user_probe(
    endpoint: Endpoint,
    endpoint_lines: &str,
    sections: &str,
    headers: &[(&str, &str)],
    certificate: Option<&ClientCertificate>,
) -> Vec<String> {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    let yaml = forwarded_user_yaml(endpoint, port, upstream.port, endpoint_lines, sections);

    apply_settings(&yaml).await;
    serve(port);

    let mut headers = headers.to_vec();
    headers.extend_from_slice(FORGED_BY_THE_CLIENT);

    let reply = send_with_certificate(
        endpoint.client(),
        port,
        "localhost",
        &format!("localhost:{port}"),
        &headers,
        certificate,
    )
    .await;

    let outcome = Outcome::new(reply, &upstream).await;
    assert!(outcome.served(), "{endpoint:?}: {outcome:#?}\n{yaml}");

    forwarded_user_lines(&outcome.upstream_requests[0])
}

/// The lines of an upstream request's head which an upstream could read as `X-Forwarded-User` or
/// `X-Forwarded-ClientCertId`, sorted: the order of the headers is no part of what is checked.
fn forwarded_user_lines(upstream_request: &str) -> Vec<String> {
    let mut lines: Vec<String> = upstream_request
        .lines()
        .skip(1)
        .filter(|line| {
            [
                "x-forwarded-user:",
                "x_forwarded_user:",
                "x-forwarded-clientcertid:",
                "x_forwarded_clientcertid:",
            ]
            .iter()
            .any(|name| line.starts_with(name))
        })
        .map(str::to_string)
        .collect();

    lines.sort();
    lines
}

/// A client-certificate ca made for one test - loaded into the proxy under an id of its own,
/// since the certificate cache is shared by every test - and a certificate it issued, with the
/// serial `serial` as ca-api numbers them.
pub(super) struct ClientCertificate {
    ca_id: String,
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl ClientCertificate {
    async fn issue(cn: &str, serial: u64) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose, SerialNumber,
        };

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "location tests ca");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.serial_number = Some(SerialNumber::from(serial));
        let cert = params.signed_by(&key, &issuer).unwrap();

        let ca_id = unique_id("location_tests_ca");

        let ca = Arc::new(
            crate::tcp_listener::https::ClientCertificateCa::new(
                vec![ca_cert.der().clone()],
                None,
                vec![],
                None,
            )
            .unwrap(),
        );

        let id = ca_id.clone();
        crate::app::APP_CTX
            .ssl_certificates_cache
            .write(move |cache| {
                cache.client_ca.insert(
                    crate::configurations::SslCertificateIdRef::new(id.as_str()),
                    ca,
                );
            })
            .await;

        Self {
            ca_id,
            cert: cert.der().clone(),
            key: key.serialize_der(),
        }
    }
}

/// "Example of serving redirect to the same url but with https schema" - under `hosts:`.
const README_REDIRECT_EXAMPLE: &str = "  7700:\n    endpoint:\n      type: http\n\n    locations:\n    - type: static\n      status_code: 302\n      modify_http_headers:\n        add:\n          response:\n          - name: Location\n            value: https://${HOST_PORT}${PATH_AND_QUERY}\n";

/// The README's redirect example gives its `Location` through `modify_http_headers` of the
/// location, on a `type: http` endpoint - a static location, which answers itself. The 302 has
/// its `Location` there, and under `type: http2` as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readme_redirect_example_redirects() {
    assert!(readme().contains(README_REDIRECT_EXAMPLE));

    let mut seen = Vec::new();

    for endpoint in [Endpoint::Http, Endpoint::Http2] {
        let port = free_port().await;

        let yaml = format!("hosts:\n{README_REDIRECT_EXAMPLE}")
            .replace("  7700:", &format!("  localhost:{port}:"))
            .replace("type: http\n", &format!("type: {}\n", endpoint.type_name()));

        apply_settings(&yaml).await;
        serve(port);

        let host = format!("localhost:{port}");
        let reply = send(endpoint.client(), port, "localhost", &host, &[]).await;

        let location = reply
            .headers
            .lines()
            .find(|line| line.starts_with("location: "))
            .map(|line| line.to_string());

        println!(
            "  {:<6} status {:?}, {}",
            endpoint.column(),
            reply.status,
            location.as_deref().unwrap_or("no Location header")
        );

        seen.push((endpoint, reply.status, location));
    }

    for (_endpoint, status, location) in &seen {
        assert_eq!(*status, Some(302), "{seen:?}");
        assert!(
            location
                .as_deref()
                .unwrap_or("")
                .starts_with("location: https://localhost"),
            "{seen:?}"
        );
    }
}

/// `domain_name` of a location is the name an https upstream is asked for, on both paths. The
/// upstream here is given by its address, so without `domain_name` the ClientHello would carry
/// no server name at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn location_domain_name_by_endpoint_type() {
    my_tls::install_default_crypto_providers();

    let mut seen = Vec::new();

    for endpoint in [
        Endpoint::Http,
        Endpoint::Https,
        Endpoint::Http2,
        Endpoint::Https2OverH2,
    ] {
        let (upstream_port, server_names) = start_server_name_recorder().await;
        let port = free_port().await;

        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n    locations:\n    - proxy_pass_to: https://127.0.0.1:{upstream_port}\n      domain_name: upstream.internal\n",
            endpoint_type = endpoint.type_name(),
        );

        apply_settings(&yaml).await;
        serve(port);

        // The handshake with this upstream never completes, so the answer is an error page;
        // what matters is the ClientHello the upstream got.
        let host = format!("localhost:{port}");
        let reply = send(endpoint.client(), port, "localhost", &host, &[]).await;

        let server_name = server_names.lock().unwrap().first().cloned();

        println!(
            "  {:<24} the upstream was asked for: {:?}   (the client got {:?})",
            endpoint.column(),
            server_name,
            reply.status
        );

        seen.push((endpoint, server_name));
    }

    let asked_for = Some(Some("upstream.internal".to_string()));

    assert_eq!(
        seen,
        vec![
            (Endpoint::Http, asked_for.clone()),
            (Endpoint::Https, asked_for.clone()),
            (Endpoint::Http2, asked_for.clone()),
            (Endpoint::Https2OverH2, asked_for),
        ]
    );
}

/// A TLS upstream which notes the server name of every ClientHello and hangs up.
async fn start_server_name_recorder() -> (u16, Arc<Mutex<Vec<Option<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_names = Arc::new(Mutex::new(Vec::new()));

    let seen = server_names.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };

            let seen = seen.clone();

            tokio::spawn(async move {
                let acceptor = my_tls::tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                );

                if let Ok(start) = acceptor.await {
                    let server_name = start.client_hello().server_name().map(str::to_string);
                    seen.lock().unwrap().push(server_name);
                }
            });
        }
    });

    (port, server_names)
}

/// `hsts` of an endpoint: every https endpoint sends `Strict-Transport-Security`, whichever of
/// the two paths serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_hsts_by_endpoint_type() {
    my_tls::install_default_crypto_providers();

    let mut seen = Vec::new();

    for endpoint in [
        Endpoint::Https,
        Endpoint::Https2OverH2,
        Endpoint::Https2OverHttp1,
    ] {
        let upstream = Upstream::start().await;
        let port = free_port().await;

        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n      hsts: true\n    locations:\n    - proxy_pass_to: http://127.0.0.1:{upstream_port}\n",
            endpoint_type = endpoint.type_name(),
            upstream_port = upstream.port,
        );

        apply_settings(&yaml).await;
        serve(port);

        let host = format!("localhost:{port}");
        let reply = send(endpoint.client(), port, "localhost", &host, &[]).await;
        let outcome = Outcome::new(reply, &upstream).await;
        assert!(outcome.served(), "{outcome:#?}");

        let has_hsts = outcome
            .response_headers
            .contains("strict-transport-security: ");

        println!(
            "  {:<24} Strict-Transport-Security in the response: {}",
            endpoint.column(),
            has_hsts
        );

        seen.push((endpoint, has_hsts));
    }

    assert_eq!(
        seen,
        vec![
            (Endpoint::Https, true),
            (Endpoint::Https2OverH2, true),
            (Endpoint::Https2OverHttp1, true),
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// The proxy under test
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint {
    Http,
    Https,
    Http2,
    /// `type: https2`, the client negotiates `h2`.
    Https2OverH2,
    /// `type: https2`, the client negotiates `http/1.1` - still served by hyper.
    Https2OverHttp1,
    /// `type: mcp`: TLS, then a raw byte bridge to the first location.
    Mcp,
    /// `type: tcp`: a raw byte bridge to the first location.
    Tcp,
}

impl Endpoint {
    fn type_name(self) -> &'static str {
        match self {
            Endpoint::Http => "http",
            Endpoint::Https => "https",
            Endpoint::Http2 => "http2",
            Endpoint::Https2OverH2 | Endpoint::Https2OverHttp1 => "https2",
            Endpoint::Mcp => "mcp",
            Endpoint::Tcp => "tcp",
        }
    }

    fn column(self) -> &'static str {
        match self {
            Endpoint::Http => "http",
            Endpoint::Https => "https",
            Endpoint::Http2 => "http2",
            Endpoint::Https2OverH2 => "https2 (h2 client)",
            Endpoint::Https2OverHttp1 => "https2 (http/1.1 client)",
            Endpoint::Mcp => "mcp",
            Endpoint::Tcp => "tcp",
        }
    }

    fn client(self) -> Client {
        match self {
            Endpoint::Http | Endpoint::Tcp => Client::PlainHttp1,
            Endpoint::Http2 => Client::PlainH2,
            Endpoint::Https | Endpoint::Https2OverHttp1 | Endpoint::Mcp => Client::TlsHttp1,
            Endpoint::Https2OverH2 => Client::TlsH2,
        }
    }

    fn proxy_pass_to(self, upstream_port: u16) -> String {
        match self {
            Endpoint::Tcp => format!("127.0.0.1:{upstream_port}"),
            _ => format!("http://127.0.0.1:{upstream_port}"),
        }
    }
}

/// One request to one endpoint of `endpoint`'s type, set up as `setup` says.
async fn probe(endpoint: Endpoint, setup: &Setup) -> Outcome {
    let upstream = Upstream::start().await;
    let port = free_port().await;
    let other_port = free_port().await;

    let yaml = settings_yaml(endpoint, setup, port, other_port, upstream.port);

    apply_settings(&yaml).await;
    serve(port);

    let authorization = [("x-api-key", LOCATION_TOKEN)];
    let headers: &[(&str, &str)] = if setup.request_is_authorized {
        &authorization
    } else {
        &[]
    };

    let reply = send(
        endpoint.client(),
        port,
        "localhost",
        &format!("localhost:{port}"),
        headers,
    )
    .await;

    let mut outcome = Outcome::new(reply, &upstream).await;
    outcome.settings = yaml;
    outcome
}

fn settings_yaml(
    endpoint: Endpoint,
    setup: &Setup,
    port: u16,
    other_port: u16,
    upstream_port: u16,
) -> String {
    let id = unique_id("probe");
    let location_list_id = format!("{id}_location_list");
    let endpoint_list_id = format!("{id}_endpoint_list");
    let proxy_pass_to = endpoint.proxy_pass_to(upstream_port);

    let mut endpoint_lines = String::new();
    let mut location_lines = String::new();
    let mut other_hosts = String::new();
    let mut ip_white_lists = String::new();
    let mut country_white_lists = String::new();
    let mut sections = String::new();

    if let Some(list) = setup.location_list {
        location_lines.push_str(&format!("      whitelisted_ip: {location_list_id}\n"));
        ip_white_lists.push_str(&format!("  {location_list_id}:{}", yaml_list_value(list)));

        if setup.another_endpoint_uses_the_list {
            other_hosts.push_str(&format!(
                "  localhost:{other_port}:\n    endpoint:\n      type: http\n      whitelisted_ip: {location_list_id}\n    locations:\n    - proxy_pass_to: http://127.0.0.1:{upstream_port}\n"
            ));
        }
    }

    if setup.location_list_is_not_declared {
        location_lines.push_str(&format!("      whitelisted_ip: {location_list_id}\n"));
    }

    if let Some(list) = setup.endpoint_list {
        endpoint_lines.push_str(&format!("      whitelisted_ip: {endpoint_list_id}\n"));
        ip_white_lists.push_str(&format!("  {endpoint_list_id}:{}", yaml_list_value(list)));
    }

    if setup.endpoint_list_is_not_declared {
        endpoint_lines.push_str(&format!("      whitelisted_ip: {endpoint_list_id}\n"));
    }

    if let Some(countries) = setup.location_countries {
        let list_id = format!("{id}_location_countries");
        location_lines.push_str(&format!("      whitelisted_country: {list_id}\n"));
        country_white_lists.push_str(&format!("  {list_id}:{}", yaml_list_value(countries)));
    }

    if setup.location_countries_are_not_declared {
        location_lines.push_str(&format!(
            "      whitelisted_country: {id}_location_countries\n"
        ));
    }

    if let Some(countries) = setup.endpoint_countries {
        let list_id = format!("{id}_endpoint_countries");
        endpoint_lines.push_str(&format!("      whitelisted_country: {list_id}\n"));
        country_white_lists.push_str(&format!("  {list_id}:{}", yaml_list_value(countries)));
    }

    if setup.endpoint_countries_are_not_declared {
        endpoint_lines.push_str(&format!(
            "      whitelisted_country: {id}_endpoint_countries\n"
        ));
    }

    if setup.location_api_keys_auth {
        location_lines.push_str(&format!("      api_keys_auth: {id}_keys\n"));
        sections.push_str(&format!(
            "api_keys:\n  {id}_keys:\n  - \"{LOCATION_TOKEN}\"\n"
        ));
    }

    if setup.endpoint_google_auth {
        endpoint_lines.push_str(&format!("      google_auth: {id}_g_auth\n"));
        sections.push_str(&format!(
            "g_auth:\n  {id}_g_auth:\n    client_id: test-client-id\n    client_secret: test-client-secret\n    whitelisted_domains: example.com\n"
        ));
    }

    if setup.endpoint_allowed_users {
        endpoint_lines.push_str(&format!("      allowed_users: {id}_users\n"));
        sections.push_str(&format!(
            "allowed_users:\n  {id}_users:\n  - someone@example.com\n"
        ));
    }

    if !ip_white_lists.is_empty() {
        sections.push_str(&format!("ip_white_lists:\n{ip_white_lists}"));
    }

    if !country_white_lists.is_empty() {
        sections.push_str(&format!("country_white_lists:\n{country_white_lists}"));
    }

    format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n{endpoint_lines}    locations:\n    - proxy_pass_to: {proxy_pass_to}\n{location_lines}{other_hosts}{sections}",
        endpoint_type = endpoint.type_name(),
    )
}

/// The value of a key holding the list: on the lines after the key - or `[]` on its line, when
/// there are no items (a key with nothing under it is `null`, not a list).
fn yaml_list_value(items: &[&str]) -> String {
    if items.is_empty() {
        " []\n".to_string()
    } else {
        format!("\n{}", yaml_list(items))
    }
}

fn yaml_list(items: &[&str]) -> String {
    items
        .iter()
        .map(|item| format!("    - \"{item}\"\n"))
        .collect()
}

pub(super) fn unique_id(prefix: &str) -> String {
    format!(
        "{prefix}_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    )
}

/// What `flows::load_everything_from_settings` does with a settings file, for the settings in
/// `yaml`: every host goes through `scripts::compile_host_configuration` - `existing` being what
/// the same port got from the hosts of these settings before it - and the port configurations
/// are published into the live configuration, where the accept loop looks its port up. A port
/// is replaced as a whole, as the flow does.
///
/// Two things are left out, and neither takes part in what is tested: the file is not read from
/// `~/.my-reverse-proxy`, and `${variables}` are not substituted (the settings here have none, so
/// `SettingsCompiled::populate` would copy every field as it is). The flow swaps the whole port
/// map in; here the ports are added to it, to leave the ports of other tests alone.
pub(super) async fn apply_settings(yaml: &str) {
    if let Err(err) = try_apply_settings(yaml).await {
        panic!("{err}\n{yaml}");
    }
}

async fn try_apply_settings(yaml: &str) -> Result<(), String> {
    let model: SettingsModel = my_settings_reader::serde_yaml::from_str(yaml)
        .map_err(|err| format!("the settings do not parse: {err}"))?;

    // The flow publishes the keys of the settings; here they are added next to the ones of the
    // other tests, under ids of their own.
    for (keys_id, keys) in model.api_keys.iter().flatten() {
        let keys: Vec<&str> = keys.iter().map(|key| key.as_str()).collect();
        crate::app::APP_CTX.api_keys.add_for_tests(keys_id, &keys);
    }

    let settings = SettingsCompiled {
        hosts: model.hosts,
        ip_white_lists: model.ip_white_lists.unwrap_or_default(),
        country_white_lists: model.country_white_lists.unwrap_or_default(),
        allowed_users: model.allowed_users.unwrap_or_default(),
        g_auth: model.g_auth.unwrap_or_default(),
        client_certificate_ca: model.client_certificate_ca.unwrap_or_default(),
        ..Default::default()
    };

    // Each port as these settings make it - not merged into what the live configuration has on
    // it: the tests share that configuration, and what another test put there for a port it was
    // handed stays there after that test.
    let mut ports: std::collections::HashMap<u16, crate::configurations::ListenConfiguration> =
        std::collections::HashMap::new();

    for (host_id, host_settings) in &settings.hosts {
        let endpoint_host = settings.get_endpoint_host_string(host_id).unwrap();

        let EndpointPort::Tcp(port) = endpoint_host.get_port() else {
            panic!("{host_id} is not a tcp port");
        };

        let configuration = crate::scripts::compile_host_configuration(
            &settings,
            endpoint_host,
            host_settings,
            ports.remove(&port),
        )
        .await
        .map_err(|err| format!("host {host_id} does not compile: {err}"))?;

        ports.insert(port, configuration);
    }

    crate::app::APP_CTX
        .current_configuration
        .write(move |config| {
            for (port, configuration) in ports {
                config.listen_tcp_endpoints.insert(port, configuration);
            }
        })
        .await;

    Ok(())
}

/// The accept loop the proxy runs for a tcp port. `sync_endpoints` starts it on 0.0.0.0; here it
/// is on the loopback.
pub(super) fn serve(port: u16) {
    super::start_listen_tcp_server(SocketAddr::from(([127, 0, 0, 1], port)));
}

/// Where a test client connects from - and to: the proxy listens on the same loopback.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Peer {
    /// `127.0.0.1`: not Cloudflare.
    Direct,
    /// `::1`: a network of Cloudflare in the tests (see
    /// [`crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests`]).
    Cloudflare,
    /// A load balancer: it connects from `127.0.0.1`, and is served as one which connected from
    /// [`load_balancer::LOAD_BALANCER`].
    Balancer,
}

impl Peer {
    fn ip(self) -> std::net::IpAddr {
        match self {
            Self::Direct | Self::Balancer => std::net::Ipv4Addr::LOCALHOST.into(),
            Self::Cloudflare => std::net::Ipv6Addr::LOCALHOST.into(),
        }
    }
}

/// [`serve`] for a client from `peer`.
fn serve_for(peer: Peer, port: u16) {
    match peer {
        Peer::Balancer => load_balancer::serve_the_balancer(port),
        Peer::Direct | Peer::Cloudflare => {
            super::start_listen_tcp_server(SocketAddr::new(peer.ip(), port));
        }
    }
}

/// Whether a client can come from Cloudflare here: where there is no IPv6 loopback, there is
/// nothing to probe.
fn no_cloudflare_peer_here() -> bool {
    if std::net::TcpListener::bind("[::1]:0").is_ok() {
        return false;
    }

    println!("no IPv6 loopback here - nothing comes from Cloudflare");
    true
}

// ---------------------------------------------------------------------------------------------
// The upstream
// ---------------------------------------------------------------------------------------------

/// An http/1.1 upstream on a port of its own. It answers every request with [`UPSTREAM_BODY`]
/// and keeps the head of each.
pub(super) struct Upstream {
    pub(super) port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    pub(super) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));

        let seen = requests.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };

                let seen = seen.clone();

                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen.clone();

                        async move {
                            let mut head = format!("{} {}", request.method(), request.uri());

                            for (name, value) in request.headers() {
                                head.push_str(&format!(
                                    "\n{}: {}",
                                    name,
                                    value.to_str().unwrap_or("<not text>")
                                ));
                            }

                            seen.lock().unwrap().push(head);

                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from_static(UPSTREAM_BODY.as_bytes()),
                            )))
                        }
                    },
                );

                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });

        Self { port, requests }
    }

    pub(super) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Client {
    /// http/1.1 on a plain connection.
    PlainHttp1,
    /// h2 with prior knowledge on a plain connection.
    PlainH2,
    /// TLS, offering `http/1.1` only.
    TlsHttp1,
    /// TLS, offering `h2` only.
    TlsH2,
}

/// What the client got.
#[derive(Debug, Default)]
struct Reply {
    /// `None`: the connection gave no response.
    status: Option<u16>,
    headers: String,
    body: String,
    /// Why there is no response.
    error: Option<String>,
}

impl Reply {
    fn none(error: String) -> Self {
        Self {
            error: Some(error),
            ..Default::default()
        }
    }
}

/// `GET /` to the proxy on `port`: `server_name` is the SNI of a TLS connection, `host` what the
/// request is for.
async fn send(
    client: Client,
    port: u16,
    server_name: &str,
    host: &str,
    headers: &[(&str, &str)],
) -> Reply {
    send_with_certificate(client, port, server_name, host, headers, None).await
}

/// [`send`], presenting `certificate` in the TLS handshake.
async fn send_with_certificate(
    client: Client,
    port: u16,
    server_name: &str,
    host: &str,
    headers: &[(&str, &str)],
    certificate: Option<&ClientCertificate>,
) -> Reply {
    send_from(
        Peer::Direct,
        client,
        port,
        server_name,
        host,
        headers,
        certificate,
    )
    .await
}

/// [`send_with_certificate`] from `peer`.
async fn send_from(
    peer: Peer,
    client: Client,
    port: u16,
    server_name: &str,
    host: &str,
    headers: &[(&str, &str)],
    certificate: Option<&ClientCertificate>,
) -> Reply {
    match client {
        Client::PlainHttp1 => get_over_http1(connect_from(peer, port).await, host, headers).await,
        Client::PlainH2 => get_over_h2(connect_from(peer, port).await, "http", host, headers).await,
        Client::TlsHttp1 => {
            match connect_tls_from(peer, port, server_name, b"http/1.1", certificate).await {
                Ok(stream) => get_over_http1(stream, host, headers).await,
                Err(err) => Reply::none(err),
            }
        }
        Client::TlsH2 => {
            match connect_tls_from(peer, port, server_name, b"h2", certificate).await {
                Ok(stream) => get_over_h2(stream, "https", host, headers).await,
                Err(err) => Reply::none(err),
            }
        }
    }
}

/// The accept loop binds its port in a task of its own, so the first attempts may come early.
async fn connect(port: u16) -> TcpStream {
    connect_from(Peer::Direct, port).await
}

/// [`connect`] from `peer`.
async fn connect_from(peer: Peer, port: u16) -> TcpStream {
    let ip = peer.ip();

    for _ in 0..500 {
        if let Ok(stream) = TcpStream::connect((ip, port)).await {
            assert_eq!(
                stream.local_addr().unwrap().ip(),
                ip,
                "the client is expected to connect from {ip}"
            );
            return stream;
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    panic!("nothing listens on {}", SocketAddr::new(ip, port));
}

pub(super) async fn connect_tls(
    port: u16,
    server_name: &str,
    alpn: &[u8],
    certificate: Option<&ClientCertificate>,
) -> Result<TlsStream<TcpStream>, String> {
    connect_tls_from(Peer::Direct, port, server_name, alpn, certificate).await
}

/// [`connect_tls`] from `peer`.
async fn connect_tls_from(
    peer: Peer,
    port: u16,
    server_name: &str,
    alpn: &[u8],
    certificate: Option<&ClientCertificate>,
) -> Result<TlsStream<TcpStream>, String> {
    connect_tls_offering(peer, port, server_name, &[alpn], certificate).await
}

/// [`connect_tls_from`], offering each protocol of `alpn` - the server picks one.
async fn connect_tls_offering(
    peer: Peer,
    port: u16,
    server_name: &str,
    alpn: &[&[u8]],
    certificate: Option<&ClientCertificate>,
) -> Result<TlsStream<TcpStream>, String> {
    let builder = crate::ssl::client_config_builder(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert));

    let mut client_config = match certificate {
        Some(certificate) => builder
            .with_client_auth_cert(
                vec![certificate.cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certificate.key.clone())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    client_config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

    let tcp_stream = connect_from(peer, port).await;

    let connecting = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from(server_name.to_string()).unwrap(),
        tcp_stream,
    );

    match tokio::time::timeout(TIMEOUT, connecting).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err(format!("tls handshake failed: {err:?}")),
        Err(_) => Err("tls handshake timed out".to_string()),
    }
}

async fn get_over_http1<S>(stream: S, host: &str, headers: &[(&str, &str)]) -> Reply
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    request_over_http1(stream, Request::Get, host, headers).await
}

/// What a probe sends: a method, or the opening of a websocket.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Request {
    Get,
    Post,
    Options,
    /// `GET` with `Upgrade: websocket`: what a browser opens a websocket of http/1.1 with.
    WebsocketOverHttp1,
    /// The extended `CONNECT` of RFC 8441: what a browser opens a websocket of h2 with.
    WebsocketOverH2,
}

async fn request_over_http1<S>(
    stream: S,
    request_kind: Request,
    host: &str,
    headers: &[(&str, &str)],
) -> Reply
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
            Ok(result) => result,
            Err(err) => return Reply::none(format!("http/1.1 handshake failed: {err:?}")),
        };

    tokio::spawn(connection.with_upgrades());

    let method = match request_kind {
        Request::Post => hyper::Method::POST,
        Request::Options => hyper::Method::OPTIONS,
        Request::Get | Request::WebsocketOverHttp1 => hyper::Method::GET,
        Request::WebsocketOverH2 => panic!("an extended CONNECT is of h2"),
    };

    let mut request = hyper::Request::builder()
        .method(method)
        .uri("/")
        .header("host", host);

    if request_kind == Request::WebsocketOverHttp1 {
        request = request
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    }

    for (name, value) in headers {
        request = request.header(*name, *value);
    }

    let request = request.body(Empty::<Bytes>::new()).unwrap();

    into_reply(tokio::time::timeout(TIMEOUT, sender.send_request(request)).await).await
}

async fn get_over_h2<S>(stream: S, scheme: &str, host: &str, headers: &[(&str, &str)]) -> Reply
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    request_over_h2(stream, Request::Get, scheme, host, headers).await
}

async fn request_over_h2<S>(
    stream: S,
    request_kind: Request,
    scheme: &str,
    host: &str,
    headers: &[(&str, &str)],
) -> Reply
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        match hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
        {
            Ok(result) => result,
            Err(err) => return Reply::none(format!("h2 handshake failed: {err:?}")),
        };

    tokio::spawn(connection);

    let method = match request_kind {
        Request::Get => hyper::Method::GET,
        Request::Post => hyper::Method::POST,
        Request::Options => hyper::Method::OPTIONS,
        Request::WebsocketOverH2 => hyper::Method::CONNECT,
        Request::WebsocketOverHttp1 => panic!("an Upgrade is of http/1.1"),
    };

    let mut request = hyper::Request::builder()
        .method(method)
        .uri(format!("{scheme}://{host}/"));

    if request_kind == Request::WebsocketOverH2 {
        request = request.header("sec-websocket-version", "13");
    }

    for (name, value) in headers {
        request = request.header(*name, *value);
    }

    let mut request = request.body(Empty::<Bytes>::new()).unwrap();

    if request_kind == Request::WebsocketOverH2 {
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
    }

    into_reply(tokio::time::timeout(TIMEOUT, sender.send_request(request)).await).await
}

async fn into_reply(
    result: Result<
        Result<hyper::Response<hyper::body::Incoming>, hyper::Error>,
        tokio::time::error::Elapsed,
    >,
) -> Reply {
    let response = match result {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => return Reply::none(format!("no response: {err:?}")),
        Err(_) => return Reply::none("no response in time".to_string()),
    };

    let status = response.status().as_u16();

    let mut headers = String::new();
    for (name, value) in response.headers() {
        headers.push_str(&format!(
            "{}: {}\n",
            name,
            value.to_str().unwrap_or("<not text>")
        ));
    }

    let body = match tokio::time::timeout(TIMEOUT, response.into_body().collect()).await {
        Ok(Ok(body)) => String::from_utf8_lossy(&body.to_bytes()).to_string(),
        Ok(Err(err)) => format!("<the body failed: {err:?}>"),
        Err(_) => "<the body did not end in time>".to_string(),
    };

    Reply {
        status: Some(status),
        headers,
        body,
        error: None,
    }
}

/// What a probe saw, on both sides of the proxy.
#[derive(Debug)]
struct Outcome {
    /// The status the client got, `None` when the connection gave no response.
    status: Option<u16>,
    response_headers: String,
    body: String,
    error: Option<String>,
    /// The head of every request which reached the upstream.
    upstream_requests: Vec<String>,
    settings: String,
}

impl Outcome {
    async fn new(reply: Reply, upstream: &Upstream) -> Self {
        // A request which is proxied after its client was answered would still show.
        if reply.body != UPSTREAM_BODY {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        Self {
            status: reply.status,
            response_headers: reply.headers,
            body: reply.body,
            error: reply.error,
            upstream_requests: upstream.requests(),
            settings: String::new(),
        }
    }

    /// Proxied: the client has the upstream's answer, and the upstream saw exactly this request.
    fn served(&self) -> bool {
        self.status == Some(200) && self.body == UPSTREAM_BODY && self.upstream_requests.len() == 1
    }

    /// Not proxied: the upstream saw nothing, and the client does not have its answer.
    fn refused(&self) -> bool {
        self.upstream_requests.is_empty() && self.body != UPSTREAM_BODY
    }

    fn verdict(&self) -> String {
        let client = match self.status {
            Some(status) if self.body == UPSTREAM_BODY => {
                format!("{status} with the upstream's body")
            }
            Some(status) => format!("{status} from the proxy ({})", first_words(&self.body)),
            None => format!(
                "connection closed without a response ({})",
                self.error.as_deref().unwrap_or("?")
            ),
        };

        let word = if self.served() {
            "SERVED "
        } else if self.refused() {
            "REFUSED"
        } else {
            "UNCLEAR"
        };

        format!(
            "{word}  client: {client}; requests at the upstream: {}",
            self.upstream_requests.len()
        )
    }
}

/// The text of an error page of the proxy, without its markup.
fn first_words(body: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;

    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            c if !in_tag => text.push(c),
            _ => {}
        }
    }

    let words: Vec<&str> = text.split_whitespace().take(6).collect();
    words.join(" ")
}

/// The endpoints serve the proxy's self-signed certificate; what is under test is what happens
/// after the handshake.
#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::tcp_listener::https::ring_signature_verification_algorithms().supported_schemes()
    }
}

// ---------------------------------------------------------------------------------------------
// Who the client is: `X-Forwarded-For`, and `cloudflare:`
// ---------------------------------------------------------------------------------------------

/// The endpoint types which read the request: the ones `cloudflare: true` is served on.
const HTTP_ENDPOINTS: [Endpoint; 5] = [
    Endpoint::Http,
    Endpoint::Https,
    Endpoint::Http2,
    Endpoint::Https2OverH2,
    Endpoint::Https2OverHttp1,
];

/// What a client sends to pass itself off as another address - and the spelling of the first a
/// CGI-style server reads as the same `HTTP_X_FORWARDED_FOR`.
const CLIENT_IP_FORGED: &[(&str, &str)] = &[
    ("x-forwarded-for", "8.8.8.8"),
    ("x_forwarded_for", "8.8.8.8"),
    ("forwarded", "for=8.8.8.8"),
    ("x-real-ip", "8.8.8.8"),
    ("true-client-ip", "8.8.8.8"),
    ("x-client-ip", "8.8.8.8"),
    ("x-cluster-client-ip", "8.8.8.8"),
];

/// An endpoint of `endpoint`'s type in front of the upstream, with `endpoint_lines` added to it,
/// whose location tells the upstream `${ENDPOINT_IP}` in `X-Client`; `sections` go after `hosts`.
fn client_ip_yaml(
    endpoint: Endpoint,
    port: u16,
    upstream_port: u16,
    endpoint_lines: &str,
    sections: &str,
) -> String {
    format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {endpoint_type}\n{endpoint_lines}    locations:\n    - proxy_pass_to: http://127.0.0.1:{upstream_port}\n      modify_http_headers:\n        add:\n          request:\n          - name: X-Client\n            value: ${{ENDPOINT_IP}}\n{sections}",
        endpoint_type = endpoint.type_name(),
    )
}

/// The endpoint lines of each way an endpoint can be told it is behind Cloudflare: `true`, and
/// not set - on which a request from Cloudflare is served as on `true`.
const THROUGH_CLOUDFLARE: [&str; 2] = ["      cloudflare: true\n", ""];

/// One request with `headers` to an endpoint set up by [`client_ip_yaml`].
async fn client_ip_probe(
    endpoint: Endpoint,
    endpoint_lines: &str,
    sections: &str,
    headers: &[(&str, &str)],
) -> Outcome {
    client_ip_probe_from(Peer::Direct, endpoint, endpoint_lines, sections, headers).await
}

/// [`client_ip_probe`] from `peer`.
async fn client_ip_probe_from(
    peer: Peer,
    endpoint: Endpoint,
    endpoint_lines: &str,
    sections: &str,
    headers: &[(&str, &str)],
) -> Outcome {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    let yaml = client_ip_yaml(endpoint, port, upstream.port, endpoint_lines, sections);

    apply_settings(&yaml).await;
    serve_for(peer, port);

    let reply = send_from(
        peer,
        endpoint.client(),
        port,
        "localhost",
        &format!("localhost:{port}"),
        headers,
        None,
    )
    .await;

    let mut outcome = Outcome::new(reply, &upstream).await;
    outcome.settings = yaml;
    outcome
}

/// The lines of an upstream request's head which tell who the client is, sorted.
fn client_ip_lines(upstream_request: &str) -> Vec<String> {
    const NAMES: [&str; 11] = [
        "x-forwarded-for:",
        "x_forwarded_for:",
        "forwarded:",
        "x-real-ip:",
        "true-client-ip:",
        "x-client-ip:",
        "x-cluster-client-ip:",
        "cf-connecting-ip:",
        "cf_connecting_ip:",
        "cf-ipcountry:",
        "x-client:",
    ];

    let mut lines: Vec<String> = upstream_request
        .lines()
        .skip(1)
        .filter(|line| NAMES.iter().any(|name| line.starts_with(name)))
        .map(str::to_string)
        .collect();

    lines.sort();
    lines
}

/// A client which does not come from Cloudflare is the peer of the connection - on an endpoint
/// without `cloudflare:` as on a `cloudflare: false` one -, and so is a Cloudflare server on a
/// `cloudflare: false` endpoint. The upstream is told its address alone - in `X-Forwarded-For`
/// and in `${ENDPOINT_IP}` - and nothing the client sent to say otherwise, Cloudflare's headers
/// included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_not_through_cloudflare_is_the_peer_alone() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    let mut headers = CLIENT_IP_FORGED.to_vec();
    headers.extend_from_slice(&[("cf-connecting-ip", "8.8.8.8"), ("cf-ipcountry", "XX")]);

    let mut cases = vec![
        (Peer::Direct, "", "127.0.0.1"),
        (Peer::Direct, "      cloudflare: false\n", "127.0.0.1"),
    ];
    if !no_cloudflare_peer_here() {
        cases.push((Peer::Cloudflare, "      cloudflare: false\n", "::1"));
    }

    for (peer, endpoint_lines, client) in cases {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = client_ip_probe_from(peer, endpoint, endpoint_lines, "", &headers).await;
            assert!(
                outcome.served(),
                "{peer:?}, {endpoint_lines:?}, {endpoint:?}: {outcome:#?}"
            );

            assert_eq!(
                client_ip_lines(&outcome.upstream_requests[0]),
                vec![
                    format!("x-client: {client}"),
                    format!("x-forwarded-for: {client}")
                ],
                "{peer:?}, {endpoint_lines:?}, {endpoint:?}: {}",
                outcome.upstream_requests[0]
            );
        }
    }
}

/// Through Cloudflare to an endpoint with `cloudflare: true`, or without `cloudflare:`, the
/// client is the address of `CF-Connecting-IP`: `X-Forwarded-For` is the client, then the
/// Cloudflare server it came through, and `${ENDPOINT_IP}` is the client. What Cloudflare wrote
/// goes on; what the client forged does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_the_client_is_of_cf_connecting_ip() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    let mut headers = CLIENT_IP_FORGED.to_vec();
    headers.extend_from_slice(&[("cf-connecting-ip", "198.51.100.4"), ("cf-ipcountry", "UA")]);

    for endpoint_lines in THROUGH_CLOUDFLARE {
        for endpoint in HTTP_ENDPOINTS {
            let outcome =
                client_ip_probe_from(Peer::Cloudflare, endpoint, endpoint_lines, "", &headers)
                    .await;
            assert!(
                outcome.served(),
                "{endpoint_lines:?}, {endpoint:?}: {outcome:#?}"
            );

            assert_eq!(
                client_ip_lines(&outcome.upstream_requests[0]),
                vec![
                    "cf-connecting-ip: 198.51.100.4",
                    "cf-ipcountry: UA",
                    "x-client: 198.51.100.4",
                    "x-forwarded-for: 198.51.100.4, ::1",
                ],
                "{endpoint_lines:?}, {endpoint:?}: {}",
                outcome.upstream_requests[0]
            );
        }
    }
}

/// A request from Cloudflare without one `CF-Connecting-IP` which is an address can only be one
/// made to get around Cloudflare: the connection is closed without a word, and the upstream sees
/// nothing - on an endpoint with `cloudflare: true`, and on one without `cloudflare:`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_a_request_without_a_valid_cf_connecting_ip_closes_the_connection() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    let cases: [(&str, &[(&str, &str)]); 4] = [
        ("no CF-Connecting-IP", &[]),
        (
            "two CF-Connecting-IP",
            &[
                ("cf-connecting-ip", "198.51.100.4"),
                ("cf-connecting-ip", "198.51.100.5"),
            ],
        ),
        (
            "a list in CF-Connecting-IP",
            &[("cf-connecting-ip", "198.51.100.4, 8.8.8.8")],
        ),
        (
            "a second one spelled with _",
            &[
                ("cf-connecting-ip", "198.51.100.4"),
                ("cf_connecting_ip", "8.8.8.8"),
            ],
        ),
    ];

    for endpoint_lines in THROUGH_CLOUDFLARE {
        for (case, headers) in cases {
            for endpoint in HTTP_ENDPOINTS {
                let outcome =
                    client_ip_probe_from(Peer::Cloudflare, endpoint, endpoint_lines, "", headers)
                        .await;

                assert!(
                    outcome.status.is_none() && outcome.upstream_requests.is_empty(),
                    "{endpoint_lines:?}, {case}, {endpoint:?}: {outcome:#?}"
                );
            }
        }
    }
}

/// Through Cloudflare the allow-lists are of the client of `CF-Connecting-IP`, not of the
/// Cloudflare server the request came through - on an endpoint with `cloudflare: true`, and on
/// one without `cloudflare:`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_the_allow_list_is_of_cf_connecting_ip() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    for cloudflare_line in THROUGH_CLOUDFLARE {
        for endpoint in HTTP_ENDPOINTS {
            let list_id = unique_id("cloudflare");
            let endpoint_lines = format!("{cloudflare_line}      whitelisted_ip: {list_id}\n");
            let sections = format!("ip_white_lists:\n  {list_id}:\n    - \"198.51.100.4\"\n");

            let listed = client_ip_probe_from(
                Peer::Cloudflare,
                endpoint,
                &endpoint_lines,
                &sections,
                &[("cf-connecting-ip", "198.51.100.4")],
            )
            .await;
            assert!(
                listed.served(),
                "{cloudflare_line:?}, {endpoint:?}: {listed:#?}"
            );

            let not_listed = client_ip_probe_from(
                Peer::Cloudflare,
                endpoint,
                &endpoint_lines,
                &sections,
                &[("cf-connecting-ip", "198.51.100.5")],
            )
            .await;
            assert!(
                not_listed.refused() && not_listed.status.is_some(),
                "{cloudflare_line:?}, {endpoint:?}: {not_listed:#?}"
            );
        }
    }
}

/// On an endpoint without `cloudflare:` a client which does not come from Cloudflare can not
/// pass for another address by `CF-Connecting-IP`: the allow-lists are of the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_setting_a_direct_client_is_checked_by_its_own_address() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for endpoint in HTTP_ENDPOINTS {
        let list_id = unique_id("cloudflare-auto");
        let endpoint_lines = format!("      whitelisted_ip: {list_id}\n");
        let sections = format!("ip_white_lists:\n  {list_id}:\n    - \"198.51.100.4\"\n");

        let outcome = client_ip_probe_from(
            Peer::Direct,
            endpoint,
            &endpoint_lines,
            &sections,
            &[("cf-connecting-ip", "198.51.100.4")],
        )
        .await;
        assert!(outcome.refused(), "{endpoint:?}: {outcome:#?}");

        let sections = format!("ip_white_lists:\n  {list_id}:\n    - \"127.0.0.1\"\n");
        let outcome = client_ip_probe_from(
            Peer::Direct,
            endpoint,
            &endpoint_lines,
            &sections,
            &[("cf-connecting-ip", "198.51.100.4")],
        )
        .await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");
    }
}

/// A connection to a `cloudflare: true` endpoint which is not from Cloudflare is closed without a
/// word, whatever it sends: on a plain connection by its request, on a TLS one right after the
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cloudflare_endpoint_takes_no_connection_from_elsewhere() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = client_ip_probe_from(
            Peer::Direct,
            endpoint,
            "      cloudflare: true\n",
            "",
            &[("cf-connecting-ip", "198.51.100.4")],
        )
        .await;

        assert!(
            outcome.status.is_none() && outcome.upstream_requests.is_empty(),
            "{endpoint:?}: {outcome:#?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Cloudflare by http/1.1 and by h2
// ---------------------------------------------------------------------------------------------

/// Visitors of Cloudflare whose requests come over one connection it keeps to the origin.
const VISITORS: [&str; 3] = ["198.51.100.4", "2001:db8::5", "203.0.113.9"];

/// How a connection from Cloudflare speaks.
#[derive(Debug, Clone, Copy, PartialEq)]
enum CloudflareLeg {
    /// Plain http - the "Flexible" SSL mode of a zone: http/1.1.
    PlainHttp1,
    /// h2 by prior knowledge on plain http: not Cloudflare's way, but an `http` or `http2`
    /// endpoint takes it all the same.
    PlainH2,
    /// TLS, offering `http/1.1` alone: "HTTP/2 to Origin" off.
    TlsHttp1,
    /// TLS, offering `h2` and `http/1.1`: "HTTP/2 to Origin" on - the endpoint picks.
    TlsH2OrHttp1,
}

/// The lines [`client_ip_lines`] gives of a request of `visitor` through Cloudflare.
fn lines_of_visitor(visitor: &str) -> Vec<String> {
    vec![
        format!("cf-connecting-ip: {visitor}"),
        format!("x-client: {visitor}"),
        format!("x-forwarded-for: {visitor}, ::1"),
    ]
}

/// Sends a request of each of [`VISITORS`] - each with its own `CF-Connecting-IP` - over one
/// connection from Cloudflare to an endpoint of `endpoint`'s type: one after the other by
/// http/1.1, all at once by h2. Gives the protocol the connection spoke, the replies, and what
/// the upstream got.
async fn visitors_over_one_connection(
    endpoint: Endpoint,
    leg: CloudflareLeg,
    endpoint_lines: &str,
) -> (&'static str, Vec<Reply>, Vec<String>) {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    apply_settings(&client_ip_yaml(
        endpoint,
        port,
        upstream.port,
        endpoint_lines,
        "",
    ))
    .await;
    serve_for(Peer::Cloudflare, port);

    let host = format!("localhost:{port}");

    let (protocol, replies) = match leg {
        CloudflareLeg::PlainHttp1 => (
            "http/1.1",
            visitors_over_http1(connect_from(Peer::Cloudflare, port).await, &host).await,
        ),
        CloudflareLeg::PlainH2 => (
            "h2",
            visitors_over_h2(connect_from(Peer::Cloudflare, port).await, "http", &host).await,
        ),
        CloudflareLeg::TlsHttp1 | CloudflareLeg::TlsH2OrHttp1 => {
            let alpn: &[&[u8]] = match leg {
                CloudflareLeg::TlsHttp1 => &[b"http/1.1"],
                _ => &[b"h2", b"http/1.1"],
            };

            let stream = connect_tls_offering(Peer::Cloudflare, port, "localhost", alpn, None)
                .await
                .unwrap_or_else(|err| panic!("{endpoint:?}, {leg:?}: {err}"));

            if stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                ("h2", visitors_over_h2(stream, "https", &host).await)
            } else {
                ("http/1.1", visitors_over_http1(stream, &host).await)
            }
        }
    };

    (protocol, replies, upstream.requests())
}

/// One request of each of [`VISITORS`] over `stream`, one after the other: a connection kept
/// alive.
async fn visitors_over_http1<S>(stream: S, host: &str) -> Vec<Reply>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
            Ok(result) => result,
            Err(err) => return vec![Reply::none(format!("http/1.1 handshake failed: {err:?}"))],
        };

    tokio::spawn(connection);

    let mut replies = Vec::new();

    for visitor in VISITORS {
        match tokio::time::timeout(TIMEOUT, sender.ready()).await {
            Ok(Ok(())) => {}
            _ => {
                replies.push(Reply::none("the connection was not kept".to_string()));
                continue;
            }
        }

        let request = hyper::Request::get("/")
            .header("host", host)
            .header("cf-connecting-ip", visitor)
            .body(Empty::<Bytes>::new())
            .unwrap();

        replies.push(
            into_reply(tokio::time::timeout(TIMEOUT, sender.send_request(request)).await).await,
        );
    }

    replies
}

/// One request of each of [`VISITORS`] over `stream`, all at once: streams of one h2 connection.
async fn visitors_over_h2<S>(stream: S, scheme: &str, host: &str) -> Vec<Reply>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) =
        match hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
        {
            Ok(result) => result,
            Err(err) => return vec![Reply::none(format!("h2 handshake failed: {err:?}"))],
        };

    tokio::spawn(connection);

    let requests = VISITORS.map(|visitor| {
        let mut sender = sender.clone();
        let request = hyper::Request::get(format!("{scheme}://{host}/"))
            .header("cf-connecting-ip", visitor)
            .body(Empty::<Bytes>::new())
            .unwrap();

        async move {
            into_reply(tokio::time::timeout(TIMEOUT, sender.send_request(request)).await).await
        }
    });

    futures::future::join_all(requests).await
}

/// Cloudflare reaches an origin by http/1.1 - over plain http, or over TLS with "HTTP/2 to
/// Origin" off -, or by h2 - over TLS with it on, when the endpoint agrees to h2 (`https2`; an
/// `https` endpoint offers http/1.1 alone). Either way it sends the requests of all its visitors
/// over the connections it keeps: each request is of its own visitor - on an endpoint with
/// `cloudflare: true`, and on one without `cloudflare:`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_by_http1_and_by_h2_each_request_is_of_its_own_visitor() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    let cases = [
        (Endpoint::Http, CloudflareLeg::PlainHttp1, "http/1.1"),
        (Endpoint::Http2, CloudflareLeg::PlainHttp1, "http/1.1"),
        (Endpoint::Http, CloudflareLeg::PlainH2, "h2"),
        (Endpoint::Http2, CloudflareLeg::PlainH2, "h2"),
        (Endpoint::Https, CloudflareLeg::TlsHttp1, "http/1.1"),
        (Endpoint::Https, CloudflareLeg::TlsH2OrHttp1, "http/1.1"),
        (Endpoint::Https2OverH2, CloudflareLeg::TlsHttp1, "http/1.1"),
        (Endpoint::Https2OverH2, CloudflareLeg::TlsH2OrHttp1, "h2"),
    ];

    let mut expected: Vec<Vec<String>> = VISITORS.iter().map(|v| lines_of_visitor(v)).collect();
    expected.sort();

    for endpoint_lines in THROUGH_CLOUDFLARE {
        for (endpoint, leg, expected_protocol) in cases {
            let case = format!(
                "type: {}, {leg:?}, {endpoint_lines:?}",
                endpoint.type_name()
            );

            let (protocol, replies, upstream_requests) =
                visitors_over_one_connection(endpoint, leg, endpoint_lines).await;

            assert_eq!(protocol, expected_protocol, "{case}");
            assert_eq!(replies.len(), VISITORS.len(), "{case}: {replies:#?}");
            for reply in &replies {
                assert!(
                    reply.status == Some(200) && reply.body == UPSTREAM_BODY,
                    "{case}: {replies:#?}"
                );
            }

            // h2 sends them at once: the upstream may get them in any order.
            let mut got: Vec<Vec<String>> = upstream_requests
                .iter()
                .map(|request| client_ip_lines(request))
                .collect();
            got.sort();

            assert_eq!(got, expected, "{case}: {upstream_requests:#?}");
        }
    }
}

/// The proxy's own http/1.1 pipeline reads a request while the one before it is still served: a
/// client which writes the requests of several visitors at once still has each served as its
/// own visitor's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_pipelined_requests_are_each_of_its_own_visitor() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    let mut expected: Vec<Vec<String>> = VISITORS.iter().map(|v| lines_of_visitor(v)).collect();
    expected.sort();

    for endpoint_lines in THROUGH_CLOUDFLARE {
        for endpoint in [Endpoint::Http, Endpoint::Https, Endpoint::Https2OverHttp1] {
            let upstream = Upstream::start().await;
            let port = free_port().await;

            apply_settings(&client_ip_yaml(
                endpoint,
                port,
                upstream.port,
                endpoint_lines,
                "",
            ))
            .await;
            serve_for(Peer::Cloudflare, port);

            let requests: String = VISITORS
                .iter()
                .map(|visitor| {
                    format!(
                        "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nCF-Connecting-IP: {visitor}\r\n\r\n"
                    )
                })
                .collect();

            let answer = match endpoint {
                Endpoint::Http => {
                    read_answers(connect_from(Peer::Cloudflare, port).await, &requests).await
                }
                _ => {
                    let stream = connect_tls_offering(
                        Peer::Cloudflare,
                        port,
                        "localhost",
                        &[b"http/1.1"],
                        None,
                    )
                    .await
                    .unwrap_or_else(|err| panic!("{endpoint:?}: {err}"));
                    read_answers(stream, &requests).await
                }
            };

            let case = format!("{endpoint:?}, {endpoint_lines:?}");
            assert_eq!(
                answer.matches(UPSTREAM_BODY).count(),
                VISITORS.len(),
                "{case}: {answer}"
            );

            let mut got: Vec<Vec<String>> = upstream
                .requests()
                .iter()
                .map(|request| client_ip_lines(request))
                .collect();
            got.sort();

            assert_eq!(got, expected, "{case}");
        }
    }
}

/// Writes `requests` at once, and reads what comes back until an answer of the upstream to each
/// of [`VISITORS`] is there - or the time is out.
async fn read_answers<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, requests: &str) -> String {
    stream.write_all(requests.as_bytes()).await.unwrap();

    let mut answer = Vec::new();
    let mut buffer = [0u8; 4096];

    let reading = async {
        while String::from_utf8_lossy(&answer)
            .matches(UPSTREAM_BODY)
            .count()
            < VISITORS.len()
        {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => answer.extend_from_slice(&buffer[..read]),
            }
        }
    };
    let _ = tokio::time::timeout(TIMEOUT, reading).await;

    String::from_utf8_lossy(&answer).to_string()
}

/// An endpoint which reads no HTTP - a byte bridge - can not read `CF-Connecting-IP`: with
/// `cloudflare: true` it serves nobody, rather than check its allow-lists against Cloudflare.
/// Without `cloudflare:` it asks nothing of it, and with `cloudflare: false` neither.
#[tokio::test]
async fn a_byte_bridge_with_the_flag_serves_nobody() {
    for (cloudflare_line, served) in [
        ("      cloudflare: true\n", false),
        ("      cloudflare: false\n", true),
        ("", true),
    ] {
        for endpoint in [Endpoint::Mcp, Endpoint::Tcp] {
            a_byte_bridge_is_served(endpoint, cloudflare_line, served).await;
        }
    }
}

async fn a_byte_bridge_is_served(endpoint: Endpoint, cloudflare_line: &str, served: bool) {
    {
        let port = free_port().await;
        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {}\n{cloudflare_line}    locations:\n    - proxy_pass_to: {}\n",
            endpoint.type_name(),
            endpoint.proxy_pass_to(9),
        );

        apply_settings(&yaml).await;

        let reason = crate::app::APP_CTX
            .current_configuration
            .get(|config| match config.listen_tcp_endpoints.get(&port) {
                Some(crate::configurations::ListenConfiguration::Mcp(config)) => config.endpoints
                    [0]
                .not_served_reason
                .as_ref()
                .map(|reason| reason.as_str().to_string()),
                Some(crate::configurations::ListenConfiguration::Tcp(config)) => config
                    .not_served_reason
                    .as_ref()
                    .map(|reason| reason.as_str().to_string()),
                _ => None,
            })
            .await;

        if served {
            assert_eq!(reason, None, "{endpoint:?}\n{yaml}");
            return;
        }

        let reason = reason.unwrap_or_else(|| panic!("{endpoint:?} is served\n{yaml}"));
        assert!(reason.contains("'cloudflare'"), "{endpoint:?}: {reason}");
    }
}

// ---------------------------------------------------------------------------------------------
// `request_with_header_only`
// ---------------------------------------------------------------------------------------------

const ZONE_SECRET: &str = "s3cr3t-of-the-zone-0123456789abcdef";

/// The endpoint lines which require `X-Zone-Secret: <ZONE_SECRET>`.
fn zone_secret_lines() -> String {
    format!("      request_with_header_only:\n      - X-Zone-Secret: {ZONE_SECRET}\n")
}

/// The lines of an upstream request's head of the header, in any spelling.
fn zone_secret_lines_at_the_upstream(upstream_request: &str) -> Vec<String> {
    upstream_request
        .lines()
        .filter(|line| {
            crate::cloudflare::header_name_is(
                line.split(':').next().unwrap_or("").as_bytes(),
                "x-zone-secret",
            )
        })
        .map(str::to_string)
        .collect()
}

/// A request with the header is served - and the header goes no further: not as it came, not in
/// the spelling a visitor may add next to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_with_the_required_header_is_served_without_it() {
    my_tls::install_default_crypto_providers();

    for headers in [
        vec![("x-zone-secret", ZONE_SECRET)],
        vec![
            ("x-zone-secret", ZONE_SECRET),
            ("x_zone_secret", "anything"),
        ],
    ] {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = client_ip_probe(endpoint, &zone_secret_lines(), "", &headers).await;
            assert!(outcome.served(), "{endpoint:?}, {headers:?}: {outcome:#?}");

            let request = &outcome.upstream_requests[0];
            assert!(
                zone_secret_lines_at_the_upstream(request).is_empty()
                    && !request.contains(ZONE_SECRET),
                "{endpoint:?}, {headers:?}: {request}"
            );
        }
    }
}

/// A request without the header - or with it twice, or with another value - is taken for a
/// break-in: the connection is closed without a word, and the upstream sees nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_without_the_required_header_closes_the_connection_without_a_word() {
    my_tls::install_default_crypto_providers();

    let cases: [(&str, &[(&str, &str)]); 5] = [
        ("no header", &[]),
        ("another value", &[("x-zone-secret", "guess")]),
        (
            "twice",
            &[
                ("x-zone-secret", ZONE_SECRET),
                ("x-zone-secret", ZONE_SECRET),
            ],
        ),
        ("the secret under another name", &[("x-other", ZONE_SECRET)]),
        ("spelled with _", &[("x_zone_secret", ZONE_SECRET)]),
    ];

    for (case, headers) in cases {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = client_ip_probe(endpoint, &zone_secret_lines(), "", headers).await;

            assert!(
                outcome.status.is_none() && outcome.upstream_requests.is_empty(),
                "{case}, {endpoint:?}: {outcome:#?}"
            );
        }
    }
}

/// Through Cloudflare a request has to come with the header as well: a request from Cloudflare's
/// networks with a `CF-Connecting-IP` of its own choosing - what a Worker of another account can
/// send - does not get through without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_cloudflare_the_required_header_is_asked_for_too() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    for cloudflare_line in THROUGH_CLOUDFLARE {
        through_cloudflare_the_required_header_is_asked_for_by(cloudflare_line).await;
    }
}

async fn through_cloudflare_the_required_header_is_asked_for_by(cloudflare_line: &str) {
    let endpoint_lines = format!("{cloudflare_line}{}", zone_secret_lines());

    for endpoint in HTTP_ENDPOINTS {
        let with_the_header = client_ip_probe_from(
            Peer::Cloudflare,
            endpoint,
            &endpoint_lines,
            "",
            &[
                ("cf-connecting-ip", "198.51.100.4"),
                ("x-zone-secret", ZONE_SECRET),
            ],
        )
        .await;
        assert!(
            with_the_header.served(),
            "{cloudflare_line:?}, {endpoint:?}: {with_the_header:#?}"
        );
        assert_eq!(
            client_ip_lines(&with_the_header.upstream_requests[0]),
            vec![
                "cf-connecting-ip: 198.51.100.4",
                "x-client: 198.51.100.4",
                "x-forwarded-for: 198.51.100.4, ::1",
            ],
            "{cloudflare_line:?}, {endpoint:?}"
        );

        let without_it = client_ip_probe_from(
            Peer::Cloudflare,
            endpoint,
            &endpoint_lines,
            "",
            &[("cf-connecting-ip", "198.51.100.4")],
        )
        .await;
        assert!(
            without_it.status.is_none() && without_it.upstream_requests.is_empty(),
            "{cloudflare_line:?}, {endpoint:?}: {without_it:#?}"
        );
    }
}

/// The endpoint's debug log writes the headers of a request it takes: the value of the header is
/// `***` there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_debug_log_of_the_endpoint_never_has_the_value() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let upstream = Upstream::start().await;
        let port = free_port().await;
        let host_id = format!("localhost:{port}");

        apply_settings(&client_ip_yaml(
            endpoint,
            port,
            upstream.port,
            &zone_secret_lines(),
            "",
        ))
        .await;
        crate::app::APP_CTX.debug_flags.set_endpoint(&host_id, true);
        serve(port);

        let reply = send(
            endpoint.client(),
            port,
            "localhost",
            &host_id,
            &[("x-zone-secret", ZONE_SECRET)],
        )
        .await;
        let outcome = Outcome::new(reply, &upstream).await;
        crate::app::APP_CTX
            .debug_flags
            .set_endpoint(&host_id, false);
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");

        let log: Vec<String> = crate::app::APP_CTX
            .proxy_logs
            .get_by_endpoint(&host_id)
            .into_iter()
            .map(|entry| entry.message)
            .collect();

        assert!(
            log.iter().all(|line| !line.contains(ZONE_SECRET)),
            "{endpoint:?}: {log:#?}"
        );

        // The hyper path writes the headers of the request it takes.
        if matches!(
            endpoint,
            Endpoint::Http2 | Endpoint::Https2OverH2 | Endpoint::Https2OverHttp1
        ) {
            assert!(
                log.iter()
                    .any(|line| line.contains("\"x-zone-secret\": \"***\"")),
                "{endpoint:?}: {log:#?}"
            );
        }
    }
}

/// An endpoint which reads no HTTP - a byte bridge - can not see a header: with
/// `request_with_header_only` it serves nobody, rather than let everybody in.
#[tokio::test]
async fn a_byte_bridge_with_required_headers_serves_nobody() {
    for endpoint in [Endpoint::Mcp, Endpoint::Tcp] {
        let port = free_port().await;
        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: {}\n{}    locations:\n    - proxy_pass_to: {}\n",
            endpoint.type_name(),
            zone_secret_lines(),
            endpoint.proxy_pass_to(9),
        );

        apply_settings(&yaml).await;

        let reason = crate::app::APP_CTX
            .current_configuration
            .get(|config| match config.listen_tcp_endpoints.get(&port) {
                Some(crate::configurations::ListenConfiguration::Mcp(config)) => config.endpoints
                    [0]
                .not_served_reason
                .as_ref()
                .map(|reason| reason.as_str().to_string()),
                Some(crate::configurations::ListenConfiguration::Tcp(config)) => config
                    .not_served_reason
                    .as_ref()
                    .map(|reason| reason.as_str().to_string()),
                _ => None,
            })
            .await;

        let reason = reason.unwrap_or_else(|| panic!("{endpoint:?} is served\n{yaml}"));
        assert!(
            reason.contains("'request_with_header_only'"),
            "{endpoint:?}: {reason}"
        );
    }
}

/// A header the endpoint could not take away without breaking the request is refused with the
/// host - with no word of the value.
#[tokio::test]
async fn a_required_header_which_can_not_be_taken_away_refuses_the_host() {
    let port = free_port().await;
    let yaml = format!(
        "hosts:\n  localhost:{port}:\n    endpoint:\n      type: http\n      request_with_header_only:\n      - Content-Length: \"{ZONE_SECRET}\"\n    locations:\n    - proxy_pass_to: http://127.0.0.1:9\n"
    );

    let err = try_apply_settings(&yaml).await.unwrap_err();
    assert!(err.contains("can not be required"), "{err}");
    assert!(!err.contains(ZONE_SECRET), "{err}");
}

// ---------------------------------------------------------------------------------------------
// `allowed_origins`: a request of another site's page
// ---------------------------------------------------------------------------------------------

/// The `Origin` a probe of `allowed_origins` sends.
#[derive(Debug, Clone, Copy)]
enum SentOrigin {
    /// No `Origin`: not a browser.
    None,
    /// The request's own: the scheme of the endpoint, `localhost` and the port of the endpoint.
    Own,
    /// The own one, the host in capitals.
    OwnInCapitals,
    /// The own one, of another port.
    OtherPort,
    /// The own one, of the other scheme.
    OtherScheme,
    /// The own one as a websocket client of an app names it: of the url of the socket.
    OwnSocketUrl,
    /// As it is.
    Literal(&'static str),
}

impl SentOrigin {
    /// The value for a request to `endpoint` on `port` - `None`: no header.
    fn value(self, endpoint: Endpoint, port: u16) -> Option<String> {
        let (scheme, other_scheme) = match endpoint {
            Endpoint::Http | Endpoint::Http2 => ("http", "https"),
            _ => ("https", "http"),
        };

        match self {
            Self::None => None,
            Self::Own => Some(format!("{scheme}://localhost:{port}")),
            Self::OwnInCapitals => Some(format!("{scheme}://LOCALHOST:{port}")),
            Self::OtherPort => Some(format!("{scheme}://localhost:{}", port + 1)),
            Self::OtherScheme => Some(format!("{other_scheme}://localhost:{port}")),
            Self::OwnSocketUrl => Some(format!(
                "{}://localhost:{port}",
                if scheme == "https" { "wss" } else { "ws" }
            )),
            Self::Literal(origin) => Some(origin.to_string()),
        }
    }
}

/// One `request` with `origin` to an endpoint of `endpoint`'s type with `endpoint_lines`.
async fn cross_origin_probe(
    endpoint: Endpoint,
    endpoint_lines: &str,
    request: Request,
    origin: SentOrigin,
) -> Outcome {
    cross_origin_probe_with(endpoint, endpoint_lines, request, origin, &[]).await
}

/// [`cross_origin_probe`], with `extra` headers.
async fn cross_origin_probe_with(
    endpoint: Endpoint,
    endpoint_lines: &str,
    request: Request,
    origin: SentOrigin,
    extra: &[(&str, &str)],
) -> Outcome {
    let upstream = Upstream::start().await;
    let port = free_port().await;

    let yaml = client_ip_yaml(endpoint, port, upstream.port, endpoint_lines, "");

    apply_settings(&yaml).await;
    serve(port);

    let host = format!("localhost:{port}");
    let origin = origin.value(endpoint, port);
    let headers: Vec<(&str, &str)> = origin
        .as_deref()
        .map(|origin| ("origin", origin))
        .into_iter()
        .chain(extra.iter().copied())
        .collect();

    let reply = match endpoint.client() {
        Client::PlainHttp1 => {
            request_over_http1(connect(port).await, request, &host, &headers).await
        }
        Client::PlainH2 => {
            request_over_h2(connect(port).await, request, "http", &host, &headers).await
        }
        Client::TlsHttp1 => match connect_tls(port, "localhost", b"http/1.1", None).await {
            Ok(stream) => request_over_http1(stream, request, &host, &headers).await,
            Err(err) => Reply::none(err),
        },
        Client::TlsH2 => match connect_tls(port, "localhost", b"h2", None).await {
            Ok(stream) => request_over_h2(stream, request, "https", &host, &headers).await,
            Err(err) => Reply::none(err),
        },
    };

    let mut outcome = Outcome::new(reply, &upstream).await;
    outcome.settings = yaml;
    outcome
}

impl Outcome {
    /// Refused as a request of another site's page: `403` with the short line, and the upstream
    /// saw nothing.
    fn refused_as_cross_site(&self) -> bool {
        self.status == Some(403)
            && self.body == crate::cross_origin::REFUSAL_TEXT
            && self.upstream_requests.is_empty()
    }
}

const ALLOWED_ORIGIN_LINES: &str =
    "      allowed_origins:\n      - https://admin.example.com\n      - ops.example.com:8443\n";

/// A `POST` of the request's own origin, or of no browser at all, goes on - on every endpoint type
/// which reads requests, through the h1 pipeline and through hyper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_post_of_the_own_origin_or_without_origin_is_served() {
    my_tls::install_default_crypto_providers();

    for origin in [SentOrigin::None, SentOrigin::Own, SentOrigin::OwnInCapitals] {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = cross_origin_probe(endpoint, "", Request::Post, origin).await;
            assert!(outcome.served(), "{origin:?}, {endpoint:?}: {outcome:#?}");
        }
    }
}

/// A `POST` of another site's page is answered `403` and goes no further: another host, another
/// port, another scheme, `null`, something which is not an origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_post_of_another_origin_is_refused() {
    my_tls::install_default_crypto_providers();

    for origin in [
        SentOrigin::Literal("https://evil.example.com"),
        SentOrigin::OtherPort,
        SentOrigin::OtherScheme,
        SentOrigin::Literal("null"),
        SentOrigin::Literal("localhost"),
    ] {
        for endpoint in HTTP_ENDPOINTS {
            let outcome = cross_origin_probe(endpoint, "", Request::Post, origin).await;
            assert!(
                outcome.refused_as_cross_site(),
                "{origin:?}, {endpoint:?}: {outcome:#?}"
            );
        }
    }
}

/// `allowed_origins` lets the sites it names in - and those alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_origin_of_allowed_origins_is_served() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        for origin in [
            "https://admin.example.com",
            "https://admin.example.com:443",
            "https://ops.example.com:8443",
        ] {
            let outcome = cross_origin_probe(
                endpoint,
                ALLOWED_ORIGIN_LINES,
                Request::Post,
                SentOrigin::Literal(origin),
            )
            .await;
            assert!(outcome.served(), "{origin}, {endpoint:?}: {outcome:#?}");
        }

        for origin in ["http://admin.example.com", "https://ops.example.com"] {
            let outcome = cross_origin_probe(
                endpoint,
                ALLOWED_ORIGIN_LINES,
                Request::Post,
                SentOrigin::Literal(origin),
            )
            .await;
            assert!(
                outcome.refused_as_cross_site(),
                "{origin}, {endpoint:?}: {outcome:#?}"
            );
        }

        // The own origin goes on next to the list.
        let outcome = cross_origin_probe(
            endpoint,
            ALLOWED_ORIGIN_LINES,
            Request::Post,
            SentOrigin::Own,
        )
        .await;
        assert!(outcome.served(), "own, {endpoint:?}: {outcome:#?}");
    }
}

/// A `GET` is not looked at: another site's page may link to the endpoint, or load an image of
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_of_another_origin_is_served() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = cross_origin_probe(
            endpoint,
            "",
            Request::Get,
            SentOrigin::Literal("https://evil.example.com"),
        )
        .await;
        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");
    }
}

/// A websocket another site's page opens is refused before the upstream hears of it: with
/// `Upgrade` of http/1.1 - through the h1 pipeline (`http`, `https`) and through hyper (`https2`
/// with an http/1.1 client) -, and with the extended `CONNECT` of h2 (`http2`, `https2`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_opened_by_another_origin_is_refused() {
    my_tls::install_default_crypto_providers();

    let cases = [
        (Endpoint::Http, Request::WebsocketOverHttp1),
        (Endpoint::Https, Request::WebsocketOverHttp1),
        (Endpoint::Https2OverHttp1, Request::WebsocketOverHttp1),
        (Endpoint::Http2, Request::WebsocketOverH2),
        (Endpoint::Https2OverH2, Request::WebsocketOverH2),
    ];

    for (endpoint, request) in cases {
        for origin in [
            SentOrigin::Literal("https://evil.example.com"),
            SentOrigin::OtherPort,
            SentOrigin::Literal("null"),
        ] {
            let outcome = cross_origin_probe(endpoint, "", request, origin).await;
            assert!(
                outcome.refused_as_cross_site(),
                "{endpoint:?}, {request:?}, {origin:?}: {outcome:#?}"
            );
        }
    }
}

/// An entry of `allowed_origins` which is not an origin refuses the host, with a word of why.
#[tokio::test]
async fn an_allowed_origin_which_is_not_one_refuses_the_host() {
    for entry in [
        "null",
        "https://admin.example.com/",
        "https://admin.example.com/api",
    ] {
        let port = free_port().await;
        let yaml = format!(
            "hosts:\n  localhost:{port}:\n    endpoint:\n      type: http\n      allowed_origins:\n      - \"{entry}\"\n    locations:\n    - proxy_pass_to: http://127.0.0.1:9\n"
        );

        let err = try_apply_settings(&yaml).await.unwrap_err();
        assert!(err.contains("allowed_origins: "), "{entry}: {err}");
    }
}

// ---------------------------------------------------------------------------------------------
// CORS of the sites of `allowed_origins`
// ---------------------------------------------------------------------------------------------

/// What a browser asks before a `POST` of `application/json` with credentials to another site.
const PREFLIGHT_OF_A_JSON_POST: &[(&str, &str)] = &[
    ("access-control-request-method", "POST"),
    ("access-control-request-headers", "content-type"),
];

impl Outcome {
    /// The value of the response header `name` (lowercase), if it came once.
    fn response_header(&self, name: &str) -> Option<&str> {
        let mut values = self
            .response_headers
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix(": "));

        let value = values.next()?;
        values.next().is_none().then_some(value)
    }
}

/// A preflight of a site of `allowed_origins` is answered by the proxy - the upstream, which may
/// refuse every `OPTIONS`, never sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preflight_of_an_allowed_origin_is_answered_by_the_proxy() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = cross_origin_probe_with(
            endpoint,
            ALLOWED_ORIGIN_LINES,
            Request::Options,
            SentOrigin::Literal("https://admin.example.com"),
            PREFLIGHT_OF_A_JSON_POST,
        )
        .await;

        assert!(
            outcome.status == Some(204) && outcome.upstream_requests.is_empty(),
            "{endpoint:?}: {outcome:#?}"
        );

        for (name, value) in [
            ("access-control-allow-origin", "https://admin.example.com"),
            ("access-control-allow-credentials", "true"),
            ("access-control-allow-methods", "POST"),
            ("access-control-allow-headers", "content-type"),
            ("access-control-max-age", "600"),
        ] {
            assert_eq!(
                outcome.response_header(name),
                Some(value),
                "{endpoint:?}, {name}: {outcome:#?}"
            );
        }
    }
}

/// A preflight of a site `allowed_origins` does not name goes on to the upstream as before: CORS
/// of it is the upstream's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preflight_of_another_origin_goes_to_the_upstream() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        let outcome = cross_origin_probe_with(
            endpoint,
            ALLOWED_ORIGIN_LINES,
            Request::Options,
            SentOrigin::Literal("https://evil.example.com"),
            PREFLIGHT_OF_A_JSON_POST,
        )
        .await;

        assert!(outcome.served(), "{endpoint:?}: {outcome:#?}");
        assert_eq!(
            outcome.response_header("access-control-allow-origin"),
            None,
            "{endpoint:?}: {outcome:#?}"
        );
    }
}

/// The answer of the upstream to a request of a site of `allowed_origins` carries the CORS headers
/// of it - the page reads it; the one to a request of the endpoint's own site does not need them,
/// and does not get them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_to_an_allowed_origin_carries_its_cors_headers() {
    my_tls::install_default_crypto_providers();

    for endpoint in HTTP_ENDPOINTS {
        for request in [Request::Post, Request::Get] {
            let outcome = cross_origin_probe(
                endpoint,
                ALLOWED_ORIGIN_LINES,
                request,
                SentOrigin::Literal("https://admin.example.com"),
            )
            .await;

            assert!(outcome.served(), "{endpoint:?}, {request:?}: {outcome:#?}");
            assert_eq!(
                outcome.response_header("access-control-allow-origin"),
                Some("https://admin.example.com"),
                "{endpoint:?}, {request:?}: {outcome:#?}"
            );
            assert_eq!(
                outcome.response_header("access-control-allow-credentials"),
                Some("true"),
                "{endpoint:?}, {request:?}: {outcome:#?}"
            );
            assert!(
                outcome
                    .response_headers
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("vary: Origin")),
                "{endpoint:?}, {request:?}: {outcome:#?}"
            );
        }

        let own = cross_origin_probe(
            endpoint,
            ALLOWED_ORIGIN_LINES,
            Request::Post,
            SentOrigin::Own,
        )
        .await;

        assert!(own.served(), "{endpoint:?}: {own:#?}");
        assert_eq!(
            own.response_header("access-control-allow-origin"),
            None,
            "{endpoint:?}: {own:#?}"
        );
    }
}

/// A websocket client of an app (Starscream on iOS) names the url of the socket in `Origin` -
/// `wss://<host>` for a socket of `https://<host>`: it is the own origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_of_an_app_naming_its_socket_url_is_not_refused() {
    my_tls::install_default_crypto_providers();

    let cases = [
        (Endpoint::Http, Request::WebsocketOverHttp1),
        (Endpoint::Https, Request::WebsocketOverHttp1),
        (Endpoint::Https2OverHttp1, Request::WebsocketOverHttp1),
        (Endpoint::Http2, Request::WebsocketOverH2),
        (Endpoint::Https2OverH2, Request::WebsocketOverH2),
    ];

    for (endpoint, request) in cases {
        let outcome = cross_origin_probe(endpoint, "", request, SentOrigin::OwnSocketUrl).await;

        // The upstream of the tests is no websocket server: that the handshake reached it is
        // what is asked.
        assert!(
            !outcome.refused_as_cross_site() && outcome.upstream_requests.len() == 1,
            "{endpoint:?}, {request:?}: {outcome:#?}"
        );
    }
}

/// The bridge of a `type: mcp` endpoint reads no request, so no `CF-Connecting-IP` either: its
/// allow-list is of the peer of the connection, a Cloudflare server too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allow_list_of_an_mcp_endpoint_is_of_the_peer_whoever_it_is() {
    my_tls::install_default_crypto_providers();
    crate::cloudflare::the_ipv6_loopback_is_cloudflare_in_tests();
    if no_cloudflare_peer_here() {
        return;
    }

    for peer in [Peer::Direct, Peer::Cloudflare] {
        for cloudflare_line in ["", "      cloudflare: false\n"] {
            for (listed, is_served) in [("198.51.100.4", false), ("*", true)] {
                let list_id = unique_id("mcp-peer");
                let endpoint_lines = format!("{cloudflare_line}      whitelisted_ip: {list_id}\n");
                let sections = format!("ip_white_lists:\n  {list_id}:\n    - \"{listed}\"\n");

                let outcome =
                    client_ip_probe_from(peer, Endpoint::Mcp, &endpoint_lines, &sections, &[])
                        .await;

                assert_eq!(
                    (outcome.served(), outcome.refused()),
                    (is_served, !is_served),
                    "{peer:?}, {cloudflare_line:?}, {listed} is let in: {outcome:#?}"
                );
            }
        }
    }
}
