use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::combinators::BoxBody;

use crate::{
    configurations::HttpListenPortConfiguration,
    http_proxy_pass::{HttpListenPortInfo, HttpProxyPass},
    tcp_listener::{
        https::ClientCertificateData, ConnectionCut, ConnectionLifetime, SendTimeout,
        WatchedResponseBody,
    },
    types::ConnectionIp,
};

use super::{
    utils::{
        create_bad_request_response, create_err_response, host_of_request, BadRequestReason,
        RejectedRequest,
    },
    LiveEndpointCache,
};

pub struct HttpsRequestsHandler {
    endpoints: LiveEndpointCache,
    /// The peer of the connection.
    connection_ip: ConnectionIp,
    client_certificate: Option<Arc<ClientCertificateData>>,
    /// What a request cuts the connection with: see [`ConnectionCut`].
    pub cut: Arc<ConnectionCut>,
    /// The requests of the connection, and when it is closed for them: see
    /// [`ConnectionLifetime`].
    pub lifetime: Arc<ConnectionLifetime>,
}

impl HttpsRequestsHandler {
    pub fn new(
        connection_ip: ConnectionIp,
        listen_port_config: Arc<HttpListenPortConfiguration>,
        client_certificate: Option<Arc<ClientCertificateData>>,
    ) -> Self {
        Self {
            endpoints: LiveEndpointCache::new(listen_port_config),
            connection_ip,
            client_certificate,
            cut: ConnectionCut::new(connection_ip),
            lifetime: ConnectionLifetime::new(),
        }
    }

    /// `peer`: the one of the connection. When that is the `load_balancer` of the endpoint `req`
    /// goes to, the request came from another address: it is put here as soon as the endpoint is
    /// known.
    async fn get_http_proxy_pass(
        &self,
        req: &hyper::Request<hyper::body::Incoming>,
        peer: &mut ConnectionIp,
    ) -> Result<Arc<HttpProxyPass>, RejectedRequest> {
        // Picks up a `reload_settings` that happened while this connection was
        // open, and drops the cached per-Host proxy passes if it replaced this
        // port's configuration. Every mTLS / IP / auth check below therefore
        // runs against the configuration that is live NOW, not the one this
        // connection was accepted with.
        let listen_port_config = self.endpoints.load_current().await;

        let host = match host_of_request(req) {
            Ok(host) => host.to_string(),
            Err(reason) => {
                crate::app::APP_CTX.proxy_logs.write_port(
                    listen_port_config.listen_host.get_log_key().as_str(),
                    peer.get_ip_log(),
                    format!(
                        "Rejected request: {reason:?}. Uri:{}. Headers: {:?}",
                        crate::types::LoggedUri(req.uri()),
                        crate::types::HeaderList::new(
                            req.headers(),
                            &listen_port_config.required_headers()
                        )
                    ),
                );
                return Err(create_bad_request_response(
                    peer,
                    req,
                    &listen_port_config,
                    reason,
                ));
            }
        };

        let host_key = host.to_ascii_lowercase();

        // A request of a `drop` location: as if nothing were here - before every check below,
        // and before `cloudflare` and `request_with_header_only` of `handle_request`.
        if let Some(existing) = self.endpoints.get(&host_key) {
            *peer = super::utils::peer_of_request(&existing.endpoint_info, *peer, req);

            if let Some(dropped) =
                super::utils::drop_if_a_drop_location(&existing.endpoint_info, req, &self.cut).await
            {
                return Err(dropped);
            }

            return Ok(existing);
        }

        let http_endpoint_info = listen_port_config.get_http_endpoint_info(Some(host.as_str()));
        let Some(http_endpoint_info) = http_endpoint_info else {
            crate::app::APP_CTX.proxy_logs.write_port(
                listen_port_config.listen_host.get_log_key().as_str(),
                peer.get_ip_log(),
                format!(
                    "Rejected request: no endpoint configured for host [{}]",
                    host
                ),
            );
            return Err(create_bad_request_response(
                peer,
                req,
                &listen_port_config,
                BadRequestReason::NoConfigurationForHost(host.as_str()),
            ));
        };
        *peer = super::utils::peer_of_request(&http_endpoint_info, *peer, req);

        if let Some(dropped) =
            super::utils::drop_if_a_drop_location(&http_endpoint_info, req, &self.cut).await
        {
            return Err(dropped);
        }

        // A Cloudflare server reaching a `cloudflare: false` endpoint is noted at the TLS
        // handshake. A handshake of the load balancer tells nothing of who is behind it: that is
        // noted here, once for each host of the connection.
        if http_endpoint_info.cloudflare != crate::cloudflare::CloudflareMode::Always
            && http_endpoint_info.load_balancer.is_it(&self.connection_ip)
        {
            crate::cloudflare::connection_may_go_on(
                http_endpoint_info.as_str(),
                http_endpoint_info.cloudflare,
                peer,
                Some(host.as_bytes()),
            );
        }

        // mTLS is enforced only during the TLS handshake, which is bound to the
        // SNI used to open this connection. A browser may coalesce HTTP/2
        // requests for several hosts onto one connection (RFC 7540 §9.1.1), and a
        // hostile client can simply send a different `:authority`. If the
        // resolved endpoint requires a client certificate but this connection
        // presented none — or one verified by a different CA — refuse with 421
        // Misdirected Request so the client re-opens a dedicated connection
        // (with the right SNI) and performs mTLS against this endpoint's CA.
        if !http_endpoint_info.connection_satisfies_client_cert(self.client_certificate.as_deref())
        {
            crate::app::APP_CTX.proxy_logs.write_port(
                listen_port_config.listen_host.get_log_key().as_str(),
                peer.get_ip_log(),
                format!(
                    "Rejected request for host [{}]: endpoint requires a client certificate but the TLS connection presented none or one from a different CA (HTTP/2 coalescing or SNI mismatch)",
                    host
                ),
            );
            let content = crate::error_templates::generate_layout_body(
                421,
                "Misdirected Request",
                Some("A client certificate is required for this host".into()),
            );
            return Err(create_err_response(
                StatusCode::MISDIRECTED_REQUEST,
                content,
            ));
        }

        // Enforce the *request-host* endpoint's IP and country allow-lists per
        // request. The connection-level check in handle_connection only sees the
        // SNI endpoint; a coalesced / cross-`Host` request (RFC 7540 §9.1.1) must
        // still satisfy the allow-lists of the vhost it actually targets. Skipped
        // when the client IP is unknown (unix socket), matching the
        // location-level check in HttpProxyPass::send_payload. The client of a
        // request served by the rules of Cloudflare is not the peer: such requests
        // are checked one by one, by `send_payload` - as every other one is, too.
        let refusal = if http_endpoint_info.cloudflare.is_through_cloudflare(peer) {
            None
        } else {
            http_endpoint_info.address_refusal(peer).await
        };
        if let Some(refusal) = refusal {
            crate::app::APP_CTX.proxy_logs.write_port(
                listen_port_config.listen_host.get_log_key().as_str(),
                peer.get_ip_log(),
                format!("Rejected request for host [{host}]: {refusal}"),
            );
            let content = crate::error_templates::generate_layout_body(
                401,
                crate::error_templates::UNAUTHORIZED_ACCESS,
                None,
            );
            return Err(create_err_response(StatusCode::UNAUTHORIZED, content));
        }

        if crate::app::APP_CTX
            .debug_flags
            .is_endpoint_debug(http_endpoint_info.host_endpoint.as_str())
        {
            crate::app::APP_CTX.proxy_logs.write(
                http_endpoint_info.host_endpoint.as_str(),
                None,
                peer.get_ip_log(),
                format!(
                    "Detected. [{}]{}",
                    req.method(),
                    crate::types::LoggedUri(req.uri())
                ),
            );
        }

        let listening_port_info = HttpListenPortInfo {
            endpoint_type: http_endpoint_info.listen_endpoint_type,
        };

        // The connection's client-cert identity is scoped to endpoints that
        // require the same CA that verified it. On a coalesced / cross-`Host`
        // request to an endpoint with no (or another) mTLS requirement the
        // identity must stay empty — same as on a dedicated connection, where
        // such an endpoint would never have asked for a certificate.
        let client_certificate = self
            .client_certificate
            .as_ref()
            .filter(|cert| http_endpoint_info.client_cert_identity_applies(cert))
            .cloned();

        let http_proxy_pass =
            HttpProxyPass::new(http_endpoint_info, listening_port_info, client_certificate).await;

        Ok(self.endpoints.insert_or_get_existing(
            &listen_port_config,
            host_key,
            Arc::new(http_proxy_pass),
        ))
    }

    pub async fn handle_request(
        &self,
        req: hyper::Request<hyper::body::Incoming>,
    ) -> hyper::Result<hyper::Response<BoxBody<Bytes, String>>> {
        let request = self.lifetime.request_started();
        let is_head = req.method() == hyper::Method::HEAD;
        let mut access = crate::access_log::record_of_hyper_request(&req);

        let mut peer = self.connection_ip;
        let proxy_pass = self.get_http_proxy_pass(&req, &mut peer).await;

        if let Some(access) = access.as_mut() {
            access.set_client(peer.get_ip_log());
        }

        let proxy_pass = match proxy_pass {
            Ok(proxy_pass) => proxy_pass,
            Err(rejected) => return Ok(self.watched(*rejected, is_head, request, None, access)),
        };

        // Who the request is of. A `cloudflare: true` endpoint reached otherwise than through
        // Cloudflare, a request through Cloudflare without one valid `CF-Connecting-IP`, or a
        // request without the headers of `request_with_header_only`, is refused without a word:
        // the connection is cut, every request of it with it.
        let Some(client) = super::utils::client_of_request(&proxy_pass.endpoint_info, peer, &req)
        else {
            let refusal = super::utils::refuse_without_a_word(&self.cut).await;
            // A line of the access log is of an answer: to a cut connection there is none.
            let access = access.filter(|_| !self.cut.is_cut());
            return Ok(self.watched(refusal, is_head, request, Some(&proxy_pass), access));
        };

        // Behind Cloudflare the client is the one of `CF-Connecting-IP`.
        if let Some(access) = access.as_mut() {
            access.set_client(client.ip.get_ip_log());
        }

        let response =
            super::handle_requests::handle_requests(req, &proxy_pass, client, &self.cut).await?;

        Ok(self.watched(response, is_head, request, Some(&proxy_pass), access))
    }

    /// `response` as it goes out: on the connection until it is out, and not held longer than
    /// the endpoint's `write_timeout` by a client which takes nothing of it. See
    /// [`WatchedResponseBody`].
    fn watched(
        &self,
        response: hyper::Response<BoxBody<Bytes, String>>,
        is_head: bool,
        request: crate::tcp_listener::ActiveRequest,
        proxy_pass: Option<&HttpProxyPass>,
        access: Option<crate::access_log::AccessRecord>,
    ) -> hyper::Response<BoxBody<Bytes, String>> {
        use http_body_util::BodyExt;

        let send_timeout = SendTimeout {
            cut: self.cut.clone(),
            timeout: proxy_pass
                .map(|proxy_pass| proxy_pass.endpoint_info.timeouts.write_timeout)
                .unwrap_or(crate::consts::DEFAULT_WRITE_TIMEOUT),
            endpoint: proxy_pass.map(|proxy_pass| proxy_pass.endpoint_info.clone()),
            ip: self.connection_ip.get_ip_log(),
        };

        let status = response.status().as_u16();

        let response = if is_head {
            super::utils::head_alone(response)
        } else {
            response
        };

        response.map(|body| {
            WatchedResponseBody::new(body, request, send_timeout, access, status).boxed()
        })
    }

    pub async fn dispose(&self) {
        self.endpoints.dispose().await;
    }
}

pub async fn handle_request(
    request_handler: Arc<HttpsRequestsHandler>,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Result<hyper::Response<BoxBody<Bytes, String>>> {
    request_handler.handle_request(req).await
}
