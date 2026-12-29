use std::sync::Arc;

use rust_common::placeholders::*;
use rust_extensions::StrOrString;

use crate::{
    tcp_listener::https::ClientCertificateData,
    types::{ConnectionIp, HttpRequestReader},
};

use super::{HttpListenPortInfo, HttpProxyPassIdentity, ProxyPassLocations};

pub struct HttpProxyPassInner {
    /// The client certificate of the connection, when the ca of this endpoint verified it. Only
    /// the certificate is kept on the connection: a Google sign-in belongs to the one request
    /// whose cookie carries it, since an h2 connection can carry the requests of several people.
    pub client_cert: Option<Arc<ClientCertificateData>>,
    pub locations: ProxyPassLocations,
    pub http_listen_port_info: HttpListenPortInfo,
}

impl HttpProxyPassInner {
    pub fn new(
        client_cert: Option<Arc<ClientCertificateData>>,
        locations: ProxyPassLocations,
        http_listen_port_info: HttpListenPortInfo,
    ) -> Self {
        Self {
            client_cert,
            locations,
            http_listen_port_info,
        }
    }

    /// `identity`: who the request is of - what `${CLIENT_CERT_CN}` gives. `client_ip`: the client
    /// of the request - what `${ENDPOINT_IP}` gives (of a request served by the rules of
    /// Cloudflare, the address of its `CF-Connecting-IP`).
    pub fn populate_value<'s>(
        &'s self,
        value: &'s str,
        req: &impl HttpRequestReader,
        identity: Option<&HttpProxyPassIdentity>,
        client_ip: &ConnectionIp,
    ) -> StrOrString<'s> {
        if !value.contains("${") {
            return value.into();
        }

        let mut result = String::new();

        for token in PlaceholdersIterator::new(value, "${", "}") {
            match token {
                ContentToken::Text(text) => result.push_str(text),
                ContentToken::Placeholder(placeholder) => match placeholder {
                    "ENDPOINT_IP" => {
                        if let Some(ip) = client_ip.get_ip_addr() {
                            result.push_str(format!("{}", ip).as_str());
                        }
                    }

                    "PATH_AND_QUERY" => {
                        if let Some(path_and_query) = req.get_path_and_query() {
                            result.push_str(path_and_query);
                        }
                    }

                    "HOST_PORT" => {
                        if let Some(host) = req.get_host() {
                            result.push_str(host);
                        }
                    }

                    "CLIENT_CERT_CN" => {
                        // As in `X-Forwarded-User`: a name which can not travel in a header as it
                        // is would arrive as another one.
                        if let Some(user) = identity.and_then(crate::forwarded_user::value_of) {
                            result.push_str(user);
                        }
                    }

                    "ENDPOINT_SCHEMA" => {
                        if self.http_listen_port_info.endpoint_type.is_https() {
                            result.push_str("https");
                        } else {
                            result.push_str("http");
                        }
                    }
                    _ => {
                        if let Ok(value) = std::env::var(placeholder) {
                            result.push_str(&value);
                        }
                    }
                },
            }
        }

        result.into()
    }
}
