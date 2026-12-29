use std::sync::Arc;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;

use crate::{
    configurations::HttpListenPortConfiguration,
    http_proxy_pass::*,
    tcp_listener::{ConnectionCut, ConnectionLifetime, SendTimeout, WatchedResponseBody},
    types::ConnectionIp,
};

use super::{
    utils::{create_bad_request_response, host_of_request, BadRequestReason, RejectedRequest},
    LiveEndpointCache,
};

pub struct HttpRequestHandler {
    endpoints: LiveEndpointCache,
    /// The peer of the connection.
    connection_ip: ConnectionIp,
    /// What a request cuts the connection with: see [`ConnectionCut`].
    pub cut: Arc<ConnectionCut>,
    /// The requests of the connection, and when it is closed for them: see
    /// [`ConnectionLifetime`].
    pub lifetime: Arc<ConnectionLifetime>,
}

impl HttpRequestHandler {
    pub fn new(
        connection_ip: ConnectionIp,
        listen_port_config: Arc<HttpListenPortConfiguration>,
    ) -> Self {
        Self {
            endpoints: LiveEndpointCache::new(listen_port_config),
            connection_ip,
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
        // port's configuration.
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
        if http_endpoint_info.is_none() {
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
        }

        let http_endpoint_info = http_endpoint_info.unwrap();
        *peer = super::utils::peer_of_request(&http_endpoint_info, *peer, req);

        if let Some(dropped) =
            super::utils::drop_if_a_drop_location(&http_endpoint_info, req, &self.cut).await
        {
            return Err(dropped);
        }

        // A Cloudflare server reaching a `cloudflare: false` endpoint is noted - once for the host
        // of the connection: there was no TLS handshake to note it at.
        if http_endpoint_info.cloudflare != crate::cloudflare::CloudflareMode::Always {
            crate::cloudflare::connection_may_go_on(
                http_endpoint_info.as_str(),
                http_endpoint_info.cloudflare,
                peer,
                Some(host.as_bytes()),
            );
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

        let http_proxy_pass =
            HttpProxyPass::new(http_endpoint_info, listening_port_info, None).await;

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
    request_handler: Arc<HttpRequestHandler>,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Result<hyper::Response<BoxBody<Bytes, String>>> {
    request_handler.handle_request(req).await
}
