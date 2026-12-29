use std::{net::SocketAddr, sync::Arc};

use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt;

use crate::configurations::*;
use crate::tcp_listener::http_request_handler::https::HttpsRequestsHandler;
use crate::types::ConnectionIp;

use super::ClientCertificateData;

/// `slot`: the connection's place among the ones held (`max_connections`), given back with it.
pub fn handle_connection(
    accepted_tcp_stream: tokio::net::TcpStream,
    connection_ip: impl Into<ConnectionIp>,
    listening_addr: SocketAddr,
    configuration: Arc<HttpListenPortConfiguration>,
    connection_id: u64,
    slot: crate::app::ConnectionSlot,
) {
    let connection_ip = connection_ip.into();

    crate::app::spawn_named("https_connection", async move {
        let _slot = slot;
        let endpoint_port = listening_addr.port();

        let result = super::utils::lazy_accept_tcp_stream(
            endpoint_port,
            accepted_tcp_stream,
            configuration.clone(),
        )
        .await;

        let result = match result {
            Ok(result) => result,
            Err(err) => {
                crate::app::APP_CTX.proxy_logs.write_port(
                    endpoint_port.to_string().as_str(),
                    connection_ip.get_ip_log(),
                    format!("Rejected TLS connection: {}", err.message()),
                );
                // When the rejection is attributable to a specific endpoint and that endpoint is
                // in debug mode, also surface it in the endpoint's debug log so every error hitting
                // the endpoint is visible there while debugging it.
                if let Some(endpoint_host) = err.endpoint_host() {
                    if crate::app::APP_CTX
                        .debug_flags
                        .is_endpoint_debug(endpoint_host)
                    {
                        crate::app::APP_CTX.proxy_logs.write(
                            endpoint_host,
                            None,
                            connection_ip.get_ip_log(),
                            format!("Rejected TLS connection: {}", err.message()),
                        );
                    }
                }
                // Most rejections count toward the block-list, weighted by severity; only
                // white-listed IPs are exempt (enforced in `register_failure`). A server-side
                // "certificate not loaded yet" is the exception: the cert is expected to arrive
                // in the background and the client keeps retrying, so we cut the connection
                // without penalising it.
                if err.should_penalise_client() {
                    if let Some(ip) = connection_ip.get_ip_addr() {
                        crate::app::APP_CTX
                            .ip_blocklist
                            .register_failure(ip, err.block_severity());
                    }
                }
                return;
            }
        };

        if let Some(ip) = connection_ip.get_ip_addr() {
            crate::app::APP_CTX.ip_blocklist.register_success(&ip);
        }

        let (mut tls_stream, endpoint_info, cn_user_name) = result;

        // The endpoint's load balancer brings the requests of its clients: where each came from is
        // known from the request, and so is everything checked below.
        let is_of_the_load_balancer = endpoint_info.load_balancer.is_it(&connection_ip);

        // A `cloudflare: true` endpoint takes a connection from Cloudflare only: anything else is
        // closed without a word - and journaled, as a Cloudflare server reaching a
        // `cloudflare: false` endpoint is.
        let server_name = tls_stream
            .get_ref()
            .1
            .server_name()
            .map(|server_name| server_name.as_bytes().to_vec());
        if !is_of_the_load_balancer
            && !crate::cloudflare::connection_may_go_on(
                endpoint_info.as_str(),
                endpoint_info.cloudflare,
                &connection_ip,
                server_name.as_deref(),
            )
        {
            drop(tls_stream);
            return;
        }

        // The endpoint's IP and country allow-lists, by the CLIENT's IP, not the proxy's own
        // listening address. Skipped when the client IP is unknown (unix socket), matching the
        // location-level allow-list check in HttpProxyPass::send_payload. The client of a
        // connection served by the rules of Cloudflare is known only from each of its requests:
        // they are checked one by one. But a `type: mcp` endpoint reads no request, and nothing
        // would check after this: its client is the peer, a Cloudflare server too.
        // (It has no `load_balancer` either.)
        let checked_by_request = is_of_the_load_balancer
            || (!matches!(
                endpoint_info.listen_endpoint_type,
                ListenHttpEndpointType::Mcp
            ) && endpoint_info
                .cloudflare
                .is_through_cloudflare(&connection_ip));

        let refusal = if checked_by_request {
            None
        } else {
            endpoint_info.address_refusal(&connection_ip).await
        };
        if let Some(refusal) = refusal {
            // Endpoint-level rejection (endpoint resolved, client not allowed) — surface it in
            // the endpoint's debug log when the endpoint is being debugged.
            if crate::app::APP_CTX
                .debug_flags
                .is_endpoint_debug(endpoint_info.as_str())
            {
                crate::app::APP_CTX.proxy_logs.write(
                    endpoint_info.as_str(),
                    None,
                    connection_ip.get_ip_log(),
                    format!("Rejected connection: {refusal}"),
                );
            }
            let _ = tls_stream.shutdown().await;
            return;
        }

        match endpoint_info.listen_endpoint_type {
            ListenHttpEndpointType::Http1 => {
                crate::h1_proxy_server::kick_h1_reverse_proxy_server(
                    connection_ip,
                    endpoint_info,
                    tls_stream,
                    cn_user_name,
                    configuration,
                )
                .await;
            }
            ListenHttpEndpointType::Http2 => {
                serve_https2(
                    listening_addr,
                    connection_ip,
                    endpoint_info,
                    tls_stream,
                    cn_user_name,
                    endpoint_port,
                    configuration.clone(),
                )
                .await;
            }
            ListenHttpEndpointType::Https1 => {
                crate::h1_proxy_server::kick_h1_reverse_proxy_server(
                    connection_ip,
                    endpoint_info,
                    tls_stream,
                    cn_user_name,
                    configuration.clone(),
                )
                .await;
            }
            ListenHttpEndpointType::Https2 => {
                serve_https2(
                    listening_addr,
                    connection_ip,
                    endpoint_info,
                    tls_stream,
                    cn_user_name,
                    endpoint_port,
                    configuration.clone(),
                )
                .await;
            }
            ListenHttpEndpointType::Mcp => {
                println!("New mcp connection {}", connection_id);
                super::super::mcp::run_mcp_connection(
                    tls_stream,
                    &endpoint_info,
                    &connection_ip,
                    connection_id,
                )
                .await;
            }
        }
    });
}

async fn serve_https2(
    listening_addr: SocketAddr,
    connection_ip: ConnectionIp,
    endpoint_info: Arc<HttpEndpointInfo>,
    tls_stream: my_tls::tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    client_certificate: Option<Arc<ClientCertificateData>>,
    endpoint_port: u16,
    configuration: Arc<HttpListenPortConfiguration>,
) {
    use hyper::service::service_fn;
    use hyper_util::server::conn::auto::Builder;

    use hyper_util::rt::{TokioExecutor, TokioTimer};

    let endpoint_name = format!("https://{}", listening_addr);

    crate::app::APP_CTX
        .prometheus
        .inc_http2_server_connections(endpoint_name.as_str());

    let endpoint_host_key = endpoint_info.host_endpoint.as_str().to_string();
    crate::app::APP_CTX.metrics.update(|itm| {
        itm.connection_by_port.inc(&endpoint_port);
        itm.connection_by_endpoint.inc(&endpoint_host_key);
    });

    // Slow-client protection: hyper applies `header_read_timeout` - the head of every request
    // of an http/1.1 client, and the idle wait of a keep-alive connection for its next one - and
    // the h2 PINGs only with a timer. What comes before the first request is timed below.
    let client_timeouts = endpoint_info.client_timeouts;
    let connection_settings = endpoint_info.connection_settings;

    let mut http_builder = Builder::new(TokioExecutor::new());
    http_builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(client_timeouts.header_read_timeout)
        .max_buf_size(connection_settings.max_request_head_size);
    http_builder
        .http2()
        .enable_connect_protocol()
        .timer(TokioTimer::new())
        .keep_alive_interval(client_timeouts.h2_keep_alive_interval)
        .keep_alive_timeout(client_timeouts.h2_keep_alive_timeout)
        .max_concurrent_streams(connection_settings.h2_max_concurrent_streams)
        .max_header_list_size(connection_settings.h2_max_header_list_size);

    // Per-request HttpProxyPasses are built lazily by the handler (keyed by the
    // request's Host), so there is no pre-seeded entry to build here.
    let https_requests_handler =
        HttpsRequestsHandler::new(connection_ip, configuration, client_certificate);

    let https_requests_handler = Arc::new(https_requests_handler);

    let https_requests_handler_dispose = https_requests_handler.clone();
    let cut = https_requests_handler.cut.clone();
    // Closes the connection once it is idle, or served enough requests: see
    // `ConnectionLifetime`.
    let lifetime = https_requests_handler.lifetime.clone();

    // `with_upgrades` is what lets an HTTP/1.1 client on this endpoint open a
    // websocket: Cloudflare reaches an origin this way even with "HTTP/2 to
    // Origin" on. Without it hyper sends the `101` and then closes the
    // connection, so the upgrade never resolves and the pump drops the upstream.
    // The h2 side (extended CONNECT) is served the same either way.
    let first_request = crate::tcp_listener::FirstRequestDeadline::new();
    let first_request_seen = first_request.clone();

    let connection = http_builder.serve_connection_with_upgrades(
        TokioIo::new(tls_stream),
        service_fn(move |req| {
            first_request_seen.request_arrived();
            super::super::http_request_handler::https::handle_request(
                https_requests_handler.clone(),
                req,
            )
        }),
    );

    let connection = lifetime.serve(
        connection,
        |connection| connection.graceful_shutdown(),
        client_timeouts.h2_idle_timeout,
        connection_settings.max_requests_per_connection,
    );

    // A request which finds the connection must not go on cuts it: see `ConnectionCut`.
    let _ = cut
        .serve(first_request.serve(connection, client_timeouts.header_read_timeout))
        .await;

    crate::app::APP_CTX
        .prometheus
        .dec_http2_server_connections(endpoint_name.as_str());

    crate::app::APP_CTX.metrics.update(|itm| {
        itm.connection_by_port.dec(&endpoint_port);
        itm.connection_by_endpoint.dec(&endpoint_host_key);
    });

    https_requests_handler_dispose.dispose().await;
}
