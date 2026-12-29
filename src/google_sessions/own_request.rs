use std::{collections::HashMap, net::IpAddr};

use super::OwnPath;
use crate::{
    configurations::HttpEndpointInfo,
    oauth::{parse_form_urlencoded, OAuthMethod},
    types::{ConnectionIp, HttpRequestReader},
};

/// A request for one of the paths the proxy answers itself: see [`OwnPath`]. It has its own copy of
/// everything, as the h1 pipeline gives up its buffer to read the body.
pub struct OwnRequest {
    pub path: OwnPath,
    pub method: OAuthMethod,
    /// As it came, without the `?`.
    pub query: Option<String>,
    /// The scheme and the host of the endpoint, as the client names it.
    pub base_url: String,
    pub content_type: Option<String>,
    /// What the browser shows its session with.
    pub session_cookie: Option<String>,
    /// What a browser which was sent to Google shows.
    pub sign_in_cookie: Option<String>,
    pub ip: Option<IpAddr>,
    pub body: Vec<u8>,
}

impl OwnRequest {
    /// The request but its body.
    pub fn read(
        path: OwnPath,
        endpoint: &HttpEndpointInfo,
        connection_ip: &ConnectionIp,
        method: &str,
        content_type: Option<&str>,
        request: &impl HttpRequestReader,
    ) -> Self {
        Self {
            path,
            method: OAuthMethod::parse(method),
            query: request.get_query_string().map(str::to_string),
            base_url: endpoint.base_url(request.get_host()),
            content_type: content_type.map(str::to_string),
            session_cookie: own_cookie(request, super::SESSION_COOKIE_NAME).map(str::to_string),
            sign_in_cookie: own_cookie(request, super::SIGN_IN_COOKIE_NAME).map(str::to_string),
            ip: connection_ip.get_ip_addr(),
            body: Vec::new(),
        }
    }

    /// Of the form which was sent, or of the query string.
    pub(super) fn parameters(&self) -> HashMap<String, String> {
        match self.method {
            OAuthMethod::Post => parse_form_urlencoded(&String::from_utf8_lossy(&self.body)),
            OAuthMethod::Get | OAuthMethod::Other => {
                parse_form_urlencoded(self.query.as_deref().unwrap_or_default())
            }
        }
    }
}

/// `None`: there is no such cookie, or nothing in it.
pub(super) fn own_cookie<'s>(request: &'s impl HttpRequestReader, name: &str) -> Option<&'s str> {
    request
        .get_cookie(name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}
