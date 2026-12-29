use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::configurations::{
    dynamic_upstream, DynamicUpstreamRefusal, MyReverseProxyRemoteEndpoint, ProxyPassToConfig,
    ProxyPassToModel,
};
use crate::h1_remote_connection::{mcp_path, H1PoolHolder};
use crate::h1_utils::Http1Headers;
use crate::network_stream::*;
use crate::types::ConnectionIp;

use super::super::{
    H1HeadersKind, H1Reader, HttpConnectionInfo, HttpHeadersReader, ProxyServerError, ReadAhead,
};
use super::own_answer::{say_the_connection_closes, OwnAnswer};
use super::own_response_headers::own_response_headers;
use super::{
    run_client_writer, run_h2_upstream_request, run_oauth_gate, run_upstream_request,
    run_ws_tunnel, BodyChannelSink, H2UpstreamRequest, OAuthGateOutcome, OAuthRequestBody,
    RequestBodyEvent, ResponseEvent, ResponseQueue, ResponseSlot, UpgradeContext, UpstreamRequest,
    REQUEST_BODY_CHANNEL_CAPACITY, RESPONSE_CHANNEL_CAPACITY,
};

/// How many response slots may be queued ahead of the writer. H1 serves one
/// request at a time (no pipelining), so 1 is correct: it stops the reader from
/// dispatching — and pinning upstream connections for — later requests while a
/// long/streaming (SSE) response occupies the head slot.
const RESPONSE_QUEUE_CAPACITY: usize = 1;

/// RAII per-connection metrics gauge. Uses a `parking_lot::Mutex` (not RefCell)
/// so `&ConnGauge` is `Send` — the reader holds a borrow across `.await` while
/// dispatching. The guard is never held across an await.
struct ConnGauge {
    listen_addr: String,
    port: Option<u16>,
    endpoint: Mutex<Option<String>>,
}

impl ConnGauge {
    fn attribute_to_endpoint(&self, host: &str) {
        let mut slot = self.endpoint.lock();
        if slot.is_some() {
            return;
        }
        crate::app::APP_CTX
            .metrics
            .update(|m| m.connection_by_endpoint.inc(&host.to_string()));
        *slot = Some(host.to_string());
    }
}

impl Drop for ConnGauge {
    fn drop(&mut self) {
        crate::app::APP_CTX
            .prometheus
            .dec_http1_server_connections(&self.listen_addr);
        if let Some(port) = self.port {
            crate::app::APP_CTX
                .metrics
                .update(|m| m.connection_by_port.dec(&port));
        }
        if let Some(endpoint) = self.endpoint.lock().as_ref() {
            crate::app::APP_CTX
                .metrics
                .update(|m| m.connection_by_endpoint.dec(endpoint));
        }
    }
}

/// What the per-request reader step decided about the connection.
pub(super) enum ReaderStep {
    /// Keep reading the next request on this connection.
    Continue,
    /// Close the connection (error already responded, drop, or desync).
    Close,
    /// A websocket/CONNECT upgrade was requested — terminal for the connection;
    /// the connection entry reclaims the write half and runs the tunnel.
    /// Boxed: it happens at most once per connection, while the step itself is
    /// returned for every request.
    Upgrade(Box<UpgradeContext>),
}

/// Connection entry for the task-decomposed H1 path. Spawns the client-writer
/// task (sole owner of the write half) and runs the reader loop on this task.
///
/// `read_ahead`: what was read of the connection before it got here - see [`ReadAhead`].
pub async fn serve_reverse_proxy_pipelined<
    WritePart: NetworkStreamWritePart + Send + Sync + 'static,
    ReadPart: NetworkStreamReadPart + Send + Sync + 'static,
    TServerStream: NetworkStream<WritePart = WritePart, ReadPart = ReadPart> + Send + Sync + 'static,
>(
    server_stream: TServerStream,
    mut http_connection_info: HttpConnectionInfo,
    read_ahead: Option<ReadAhead>,
) {
    let listen_addr = http_connection_info.listen_config.listen_host.to_string();
    let port = http_connection_info.listen_config.listen_host.get_port();
    crate::app::APP_CTX
        .prometheus
        .inc_http1_server_connections(&listen_addr);
    if let Some(port) = port {
        crate::app::APP_CTX
            .metrics
            .update(|m| m.connection_by_port.inc(&port));
    }
    let conn_gauge = ConnGauge {
        listen_addr,
        port,
        endpoint: Mutex::new(None),
    };
    if let Some(endpoint_info) = http_connection_info.endpoint_info.as_ref() {
        conn_gauge.attribute_to_endpoint(endpoint_info.host_endpoint.as_str());
    }

    let (server_read_part, server_write_part) = server_stream.split();

    let timeouts = http_connection_info
        .endpoint_info
        .as_ref()
        .map(|e| e.timeouts)
        .unwrap_or_default();

    let mut h1_reader = match read_ahead {
        Some(read_ahead) => H1Reader::with_read_ahead(server_read_part, timeouts, read_ahead),
        None => H1Reader::new(server_read_part, timeouts),
    };

    // Per-connection (local) pool, keyed by upstream identity — mcp locations
    // included. A global pool would be passed in instead — same H1PoolHolder
    // interface.
    let pool = H1PoolHolder::new_local();

    let (queue_tx, queue_rx, in_flight) = ResponseQueue::new(RESPONSE_QUEUE_CAPACITY);
    let writer = crate::app::spawn_named(
        "h1_client_writer",
        run_client_writer(server_write_part, queue_rx, in_flight),
    );

    loop {
        match read_and_dispatch(
            &mut h1_reader,
            &mut http_connection_info,
            &pool,
            &queue_tx,
            &conn_gauge,
        )
        .await
        {
            ReaderStep::Continue => continue,
            ReaderStep::Close => break,
            ReaderStep::Upgrade(ctx) => {
                // Reclaim the client write half: close the queue so the writer
                // finishes any pending responses and hands the write half back.
                drop(queue_tx);
                let client_write = match writer.await {
                    Ok(Some(w)) => w,
                    // Writer closed the connection (a pending response failed) —
                    // nothing to upgrade.
                    _ => return,
                };
                let (client_read, client_leftover) = h1_reader.into_read_part();
                run_ws_tunnel(*ctx, client_read, client_leftover, client_write).await;
                return;
            }
        }
    }

    // No more requests — let the writer flush the queue and close.
    drop(queue_tx);
    let _ = writer.await;
}

async fn read_and_dispatch<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<ReadPart>,
    http_connection_info: &mut HttpConnectionInfo,
    pool: &Arc<H1PoolHolder>,
    queue_tx: &ResponseQueue,
    conn_gauge: &ConnGauge,
) -> ReaderStep {
    if let Some(endpoint_info) = http_connection_info.endpoint_info.as_ref() {
        conn_gauge.attribute_to_endpoint(endpoint_info.host_endpoint.as_str());
    }

    // Before the request names its host, the endpoint of the connection - or, on a port of
    // several vhosts that none was picked for yet, the longest of theirs.
    let header_read_timeout = match http_connection_info.endpoint_info.as_ref() {
        Some(endpoint_info) => endpoint_info.client_timeouts.header_read_timeout,
        None => {
            http_connection_info
                .listen_config
                .client_timeouts()
                .header_read_timeout
        }
    };

    // `max_request_head_size`, chosen as `header_read_timeout` is.
    let max_head_size = match http_connection_info.endpoint_info.as_ref() {
        Some(endpoint_info) => endpoint_info.connection_settings.max_request_head_size,
        None => {
            http_connection_info
                .listen_config
                .connection_settings()
                .max_request_head_size
        }
    };

    let request_headers = match h1_reader
        .read_request_headers(header_read_timeout, max_head_size, queue_tx.in_flight())
        .await
    {
        Ok(h) => h,
        Err(ProxyServerError::RequestHeadTooLarge) => {
            return respond_error(
                queue_tx,
                http_connection_info,
                None,
                ProxyServerError::RequestHeadTooLarge,
            )
            .await;
        }
        Err(err) => {
            // A head which is not one of HTTP/1.1 - garbage, or one which could be read two
            // ways (`Http1Headers::try_parse_request`) - counts against its source, as other
            // malformed HTTP does. A head which did not come in time, or a peer which went
            // away, does not. Either way the connection is closed without a word - but a load
            // balancer is told that it is the request which is wrong, not this proxy: see
            // `refuse_without_a_word`.
            if matches!(err, ProxyServerError::HeadersParseError(_)) {
                if let Some(ip) = http_connection_info.peer_ip.get_ip_addr() {
                    crate::app::APP_CTX
                        .ip_blocklist
                        .register_failure(ip, crate::app::FailureSeverity::Soft);
                }

                if http_connection_info.is_of_a_load_balancer() {
                    let mut page = crate::error_templates::BAD_REQUEST.to_vec();
                    say_the_connection_closes(&mut page);

                    let _ = emit_single_response(
                        queue_tx,
                        crate::consts::DEFAULT_WRITE_TIMEOUT,
                        page,
                        None,
                    )
                    .await;
                }
            }

            return ReaderStep::Close;
        }
    };

    http_connection_info.requests = http_connection_info.requests.saturating_add(1);

    // Until the endpoint of this request tells otherwise, the request is of the peer - not of
    // the client of the request before it.
    let peer_ip = http_connection_info.peer_ip;
    http_connection_info.set_request_client(crate::cloudflare::RequestClient::direct(peer_ip));

    let request_host_for_metric: Option<String> =
        request_headers.host_value.as_ref().and_then(|host_pos| {
            let buf = h1_reader.loop_buffer.get_data();
            if host_pos.end > buf.len() {
                return None;
            }
            let host_str = std::str::from_utf8(&buf[host_pos.start..host_pos.end]).ok()?;
            let host_no_port = match host_str.find(':') {
                Some(idx) => &host_str[..idx],
                None => host_str,
            };
            Some(host_no_port.trim().to_string())
        });

    // A settings reload replaces the port configuration; the endpoint (and its
    // locations) held by this connection must be resolved again from the new one.
    let config_reloaded = http_connection_info.pick_up_reload().await;

    let needs_endpoint_resolve = config_reloaded
        || match http_connection_info.endpoint_info.as_ref() {
            None => true,
            Some(current) => match request_host_for_metric.as_deref() {
                Some(host) => match current.host_endpoint.get_server_name() {
                    Some(server_name) => !server_name.eq_ignore_ascii_case(host),
                    // The endpoint without a name serves what no other endpoint of the port is
                    // named for: whether another one is named for this host, only the port can
                    // tell - unless it has no other endpoint.
                    None => http_connection_info.listen_config.endpoints.len() > 1,
                },
                // Of the endpoint the connection was accepted for - not of the one the request
                // before it named.
                None => {
                    current.host_endpoint.get_server_name()
                        != http_connection_info.accepted_server_name()
                }
            },
        };

    // The connection got its first endpoint with this request: a plain-http one, which had no
    // TLS handshake to tell the endpoint by.
    let mut first_endpoint_of_connection = false;

    if needs_endpoint_resolve {
        let was_none = http_connection_info.endpoint_info.is_none();

        http_connection_info.endpoint_info = h1_reader.try_find_endpoint_info(
            &request_headers,
            &http_connection_info.listen_config,
            http_connection_info.accepted_server_name(),
        );
        if was_none && http_connection_info.endpoint_info.is_some() {
            first_endpoint_of_connection = true;
            if let Some(ip) = peer_ip.get_ip_addr() {
                crate::app::APP_CTX.ip_blocklist.register_success(&ip);
            }
        }
    }

    // The endpoint is resolved before the location, so the endpoint-wide checks
    // below — mTLS, the IP allow-list and the oauth gate — cover every request
    // that reaches this vhost, including the paths no location serves (the OAuth
    // server's own `/.well-known/…` and `/oauth/…`).
    // HttpConfigurationIsNotFound carries no endpoint (and is not 5xx).
    let Some(end_point_info) = http_connection_info.endpoint_info.clone() else {
        crate::app::APP_CTX.proxy_logs.write_port(
            http_connection_info
                .listen_config
                .listen_host
                .get_log_key()
                .as_str(),
            http_connection_info.connection_ip.get_ip_log(),
            "Rejected request: no endpoint configuration resolved for connection".to_string(),
        );
        return refuse_without_a_word(
            h1_reader,
            &request_headers,
            request_host_for_metric.as_deref(),
            queue_tx,
            http_connection_info,
        )
        .await;
    };

    // Where the request came from: the peer of the connection - or, when that is the endpoint's
    // `load_balancer`, the address the balancer wrote down.
    let peer_ip = end_point_info.load_balancer.peer_of_request(peer_ip, || {
        request_headers.headers_of(h1_reader.loop_buffer.get_data())
    });
    http_connection_info.set_request_client(crate::cloudflare::RequestClient::direct(peer_ip));

    // A request of a `drop` location: as if nothing were here - the connection is closed without
    // a word before anything else is looked at. An allow-list, mTLS, `oauth`, a sign-in or
    // `api_keys_auth` answered first would tell that something is here.
    let is_dropped = {
        let first_line = request_headers.get_first_line(h1_reader.loop_buffer.get_data());
        end_point_info.drops(first_line.get_path_and_query())
    };

    if is_dropped {
        return refuse_without_a_word(
            h1_reader,
            &request_headers,
            request_host_for_metric.as_deref(),
            queue_tx,
            http_connection_info,
        )
        .await;
    }

    // A connection of the load balancer tells nothing at its TLS handshake of where its requests
    // come from: its first request does.
    let tells_the_way = first_endpoint_of_connection
        || (http_connection_info.requests == 1
            && end_point_info
                .load_balancer
                .is_it(&http_connection_info.peer_ip));

    // Who the request is of. Served by the rules of Cloudflare (`cloudflare: true`, or not set on
    // a request from Cloudflare): the address of its one `CF-Connecting-IP`, when it is from
    // Cloudflare - anything else closes the connection without a word. Otherwise: the peer
    // (and a Cloudflare server which reached a `cloudflare: false` endpoint is noted - once, by
    // the request which named the endpoint of a plain-http connection; a TLS connection was noted
    // at its handshake). Then the headers of `request_with_header_only`.
    let client = {
        let buf = h1_reader.loop_buffer.get_data();
        let host = request_headers
            .host_value
            .as_ref()
            .filter(|host| host.end <= buf.len())
            .map(|host| &buf[host.start..host.end]);

        if tells_the_way && end_point_info.cloudflare != crate::cloudflare::CloudflareMode::Always {
            crate::cloudflare::connection_may_go_on(
                end_point_info.as_str(),
                end_point_info.cloudflare,
                &peer_ip,
                host,
            );
        }

        // `CF-Connecting-IP` is read only where it is the client: nothing else looks at it.
        //
        // A request without the headers of `request_with_header_only` is taken for a break-in:
        // it closes the connection without a word as well.
        crate::cloudflare::client_of_request(
            end_point_info.as_str(),
            end_point_info.cloudflare,
            peer_ip,
            || request_headers.header_values_read_as(buf, crate::cloudflare::CF_CONNECTING_IP),
            host,
        )
        .filter(|client| {
            crate::required_headers::request_may_go_on(
                &end_point_info,
                &peer_ip,
                client,
                host,
                || request_headers.headers_of(buf),
            )
        })
    };

    let Some(client) = client else {
        return refuse_without_a_word(
            h1_reader,
            &request_headers,
            request_host_for_metric.as_deref(),
            queue_tx,
            http_connection_info,
        )
        .await;
    };

    http_connection_info.set_request_client(client);

    // The line of the access log, written with the answer: `ResponseSlot::access`.
    http_connection_info.access = access_record(
        &request_headers,
        h1_reader.loop_buffer.get_data(),
        &http_connection_info.connection_ip,
        request_host_for_metric
            .as_deref()
            .unwrap_or(end_point_info.host_endpoint.as_str()),
    );

    h1_reader.timeouts = end_point_info.timeouts;
    let write_timeout = end_point_info.timeouts.write_timeout;
    // The connection is closed once this request is answered: the client asks for that with its
    // `Connection: close`, it is the last request `max_requests_per_connection` lets the
    // connection serve, or the endpoint has `keep_alive: false`.
    let keep_alive = end_point_info.keep_alive
        && !request_headers.connection.close
        && http_connection_info.requests
            < end_point_info
                .connection_settings
                .max_requests_per_connection;
    http_connection_info.closes_after_answer = !keep_alive;
    let endpoint_for_error = end_point_info.host_endpoint.as_str().to_string();
    let max_request_body = end_point_info.max_request_body;

    // mTLS is enforced only during the TLS handshake (bound to the connection's
    // SNI). If this request was routed by Host to an endpoint that requires a
    // client certificate over a connection that presented none — or one
    // verified by a different CA (a deliberate cross-vhost request on a
    // keep-alive connection) — refuse it with 421 so the client re-opens a
    // dedicated connection and performs mTLS against this endpoint's CA.
    if !end_point_info
        .connection_satisfies_client_cert(http_connection_info.cn_user_name.as_deref())
    {
        crate::app::APP_CTX.proxy_logs.write_port(
            http_connection_info
                .listen_config
                .listen_host
                .get_log_key()
                .as_str(),
            http_connection_info.connection_ip.get_ip_log(),
            format!(
                "Rejected request for host [{}]: endpoint requires a client certificate but the TLS connection presented none or one from a different CA (cross-vhost reuse)",
                endpoint_for_error
            ),
        );
        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::MisdirectedClientCertRequired,
        )
        .await;
    }

    // Enforce the *request-host* endpoint's IP and country allow-lists per
    // request: the accept-time check only saw the SNI endpoint, and a keep-alive
    // connection can carry requests for other vhosts (mirrors the h2 handler).
    // Skipped when the client IP is unknown (unix socket).
    if end_point_info
        .address_refusal(&http_connection_info.connection_ip)
        .await
        .is_some()
    {
        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::NotAuthorized,
        )
        .await;
    }

    // The IP block-list, and `rate_limit` of the endpoint - nginx's `limit_req`. Before everything
    // the endpoint answers itself, its oauth pages included: guessing a password is limited as
    // well.
    if let Some(retry_after) = end_point_info.too_many_requests(&http_connection_info.connection_ip)
    {
        return too_many_requests(
            queue_tx,
            write_timeout,
            retry_after,
            http_connection_info.access.take(),
        )
        .await;
    }

    // An endpoint which was given an access setting it can not apply serves
    // nobody. Everybody is refused without a word; a debug ip is told the reason.
    if let Some(reason) = end_point_info.not_served_reason.as_ref() {
        let is_debug_ip = crate::app::APP_CTX
            .debug_ip
            .is_debug_ip(&http_connection_info.connection_ip);

        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::HttpResponse(crate::error_templates::not_served_h1_response(
                reason,
                is_debug_ip,
            )),
        )
        .await;
    }

    if let Some(domain) = end_point_info.tracked_domain(request_host_for_metric.as_deref()) {
        crate::app::APP_CTX.rps.inc_domain(domain);
    }

    // A path with a `..`, a `.` or an empty segment, or which an upstream may read as
    // one of another location, is not matched to a location: the location is picked by
    // the path as it is written, and the upstream would serve another one. Before the
    // oauth gate too - it looks a location up by the path as well.
    //
    // A target has no fragment (RFC 9112 §3.2). The path is read up to the `#`, while the
    // upstream would get the target whole, and may read more of it.
    let (path_is_ambiguous, own_answer) = {
        let buffer = h1_reader.loop_buffer.get_data();
        let first_line = request_headers.get_first_line(buffer);
        let (_method, path, _query) = first_line.get_verb_path_and_query();
        let has_fragment = first_line.get_path_and_query().contains('#');

        (
            has_fragment || end_point_info.path_is_ambiguous(path),
            OwnAnswer::to(&request_headers, buffer, keep_alive, write_timeout),
        )
    };

    if path_is_ambiguous {
        return refuse_the_path(
            h1_reader,
            &request_headers,
            own_answer,
            queue_tx,
            http_connection_info,
        )
        .await;
    }

    // The proxy's own OAuth 2.1 server, when this endpoint has an `oauth:`
    // block: it answers the discovery, authorize and token paths itself, and
    // gates everything else behind an access token it minted. It runs before
    // `find_location` because its own paths match no location and would
    // otherwise be answered with the 503 "location is not found" page.
    match run_oauth_gate(
        h1_reader,
        &end_point_info,
        http_connection_info,
        &request_headers,
    )
    .await
    {
        OAuthGateOutcome::Proceed => {}
        OAuthGateOutcome::Close => return ReaderStep::Close,
        OAuthGateOutcome::Answered { response, body } => {
            let own_answer = match body {
                OAuthRequestBody::Unread => own_answer,
                OAuthRequestBody::Read => own_answer.with_body_read(),
                OAuthRequestBody::ReadInPart => own_answer.with_body_read().closing(),
            };

            return own_answer
                .send(
                    h1_reader,
                    queue_tx,
                    response,
                    http_connection_info.access.take(),
                )
                .await;
        }
    }

    // A request of another site's page - a `POST`, a websocket - which `allowed_origins` does not
    // let in: `403`, and nothing of it goes upstream. A preflight of a site it names: answered by
    // the proxy. Any other request of such a site: its answer gets the CORS headers of it. After
    // the oauth gate: the proxy's own OAuth server is of no upstream. See `crate::cross_origin`.
    let (cross_site, preflight_answer, cors_origin) = {
        let buf = h1_reader.loop_buffer.get_data();
        let (method, _) = request_headers.get_first_line(buf).get_verb_and_path();
        let allowed_origins = &end_point_info.allowed_origins;

        let header = |position: &Option<crate::h1_utils::HeaderPosition>| {
            position
                .as_ref()
                .filter(|position| position.end <= buf.len())
                .map(|position| &buf[position.start..position.end])
        };

        let cross_site = allowed_origins.refuses(
            method.as_bytes(),
            header(&request_headers.upgrade_value)
                .is_some_and(crate::cross_origin::upgrades_to_websocket),
            || request_headers.headers_of(buf),
            header(&request_headers.host_value),
            end_point_info.listen_endpoint_type.is_https_or_mcp(),
        );

        let preflight_answer = allowed_origins
            .preflight(method.as_bytes(), || request_headers.headers_of(buf))
            .map(|preflight| preflight.h1_answer());

        // Checked to be visible ASCII by `listed_origin`.
        let cors_origin = allowed_origins
            .listed_origin(|| request_headers.headers_of(buf))
            .map(|origin| String::from_utf8_lossy(origin).into_owned());

        (cross_site, preflight_answer, cors_origin)
    };

    if cross_site {
        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::CrossSiteRequest,
        )
        .await;
    }

    if let Some(answer) = preflight_answer {
        h1_reader.loop_buffer.commit_read(request_headers.end);

        return own_answer
            .send(
                h1_reader,
                queue_tx,
                answer,
                http_connection_info.access.take(),
            )
            .await;
    }

    http_connection_info.cors_origin = cors_origin;

    let location = match h1_reader
        .find_location(&request_headers, http_connection_info)
        .await
    {
        Ok((location, _)) => location,
        Err(err) => {
            return respond_error(
                queue_tx,
                http_connection_info,
                Some(&endpoint_for_error),
                err,
            )
            .await
        }
    };

    // A location with `strip_path` sends on the target without its own path. Owned:
    // the target is in the loop buffer, which `compile_headers` takes mutably.
    let stripped_target = if location.strip_path {
        let first_line = request_headers.get_first_line(h1_reader.loop_buffer.get_data());
        let (_, target) = first_line.get_verb_and_path();
        Some(crate::types::strip_location_path(target, &location.path).into_owned())
    } else {
        None
    };

    // The cut can join what was on its two sides into a segment of its own - the
    // location `/a` leaves `/..%2Fx` of `/a..%2Fx` - and such a path goes to the
    // upstream no more than one which came so.
    if let Some(target) = stripped_target.as_deref() {
        let path = match target.find(['?', '#']) {
            Some(end) => &target[..end],
            None => target,
        };

        if crate::types::has_ambiguous_segment(path) {
            return refuse_the_path(
                h1_reader,
                &request_headers,
                own_answer,
                queue_tx,
                http_connection_info,
            )
            .await;
        }
    }

    // Asked first of all already (`drops`, above); kept so a drop location never goes on.
    if location.proxy_pass_to.is_drop() {
        return refuse_without_a_word(
            h1_reader,
            &request_headers,
            request_host_for_metric.as_deref(),
            queue_tx,
            http_connection_info,
        )
        .await;
    }

    // The location's own IP allow-list - the same rule the hyper path has in
    // `HttpProxyPass::send_payload`. Checked before `authorize`, so an address
    // which is not listed can not even probe the location's `api_keys_auth`.
    if !location
        .ip_is_allowed(&http_connection_info.connection_ip)
        .await
    {
        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::NotAuthorized,
        )
        .await;
    }

    // `rate_limit` of the location - nginx's `limit_req`. Before `authorize`: guessing a key is
    // limited as well.
    if let Some(retry_after) = location.too_many_requests(&http_connection_info.connection_ip) {
        return too_many_requests(
            queue_tx,
            write_timeout,
            retry_after,
            http_connection_info.access.take(),
        )
        .await;
    }

    // `max_request_body`: a body which says it is larger is refused before anything goes
    // upstream. One which does not say is cut as it passes the limit (`BodyChannelSink`).
    if let (Some(max_request_body), crate::h1_utils::HttpContentLength::Known(size)) = (
        end_point_info.max_request_body,
        request_headers.content_length,
    ) {
        if size > max_request_body {
            return respond_error(
                queue_tx,
                http_connection_info,
                Some(&endpoint_for_error),
                ProxyServerError::RequestBodyTooLarge,
            )
            .await;
        }
    }

    let identity = match h1_reader
        .authorize(
            &end_point_info,
            location,
            http_connection_info,
            &request_headers,
        )
        .await
    {
        Ok(identity) => identity,
        Err(ProxyServerError::OwnAnswer(answer)) => {
            h1_reader.loop_buffer.commit_read(request_headers.end);

            return own_answer
                .send(
                    h1_reader,
                    queue_tx,
                    answer,
                    http_connection_info.access.take(),
                )
                .await;
        }
        Err(err) => {
            return respond_error(
                queue_tx,
                http_connection_info,
                Some(&endpoint_for_error),
                err,
            )
            .await
        }
    };

    if !end_point_info.user_is_allowed(&identity).await {
        return respond_error(
            queue_tx,
            http_connection_info,
            Some(&endpoint_for_error),
            ProxyServerError::NotAuthorized,
        )
        .await;
    }

    // Resolve dynamic_proxy → a per-request synthetic upstream + Host override.
    let (synthetic_proxy_pass_to, dynamic_host_override): (
        Option<ProxyPassToConfig>,
        Option<String>,
    ) = match &location.proxy_pass_to {
        ProxyPassToConfig::DynamicProxy(config) => {
            let buf = h1_reader.loop_buffer.get_data();
            let proxy_to = match request_headers.find_header_value_str(buf, b"proxy-to") {
                Some(v) => v.to_string(),
                None => {
                    return respond_error(
                        queue_tx,
                        http_connection_info,
                        Some(&endpoint_for_error),
                        ProxyServerError::ProxyToHeaderMissing,
                    )
                    .await
                }
            };
            let upstream = match dynamic_upstream(&proxy_to, &config.allowed_hosts) {
                Ok(upstream) => upstream,
                Err(refusal) => {
                    return respond_error(
                        queue_tx,
                        http_connection_info,
                        Some(&endpoint_for_error),
                        match refusal {
                            DynamicUpstreamRefusal::Invalid => {
                                ProxyServerError::ProxyToHeaderInvalid
                            }
                            DynamicUpstreamRefusal::HostNotAllowed => {
                                ProxyServerError::ProxyToHostNotAllowed
                            }
                        },
                    )
                    .await
                }
            };
            let host_port = upstream.endpoint.get_host_port().to_string();
            let synth = ProxyPassToConfig::Http1(ProxyPassToModel {
                remote_host: MyReverseProxyRemoteEndpoint::Direct {
                    remote_host: Arc::new(upstream.endpoint),
                },
                socket_path_and_query: None,
                server_name: None,
                request_timeout: config.request_timeout,
                connect_timeout: config.connect_timeout,
                pool_tuning: crate::configurations::PoolTuning::default(),
                may_be_control_port: upstream.may_be_control_port,
            });
            (Some(synth), Some(host_port))
        }
        _ => (None, None),
    };

    let proxy_pass_to_owned: ProxyPassToConfig =
        synthetic_proxy_pass_to.unwrap_or_else(|| location.proxy_pass_to.clone());

    let content_length = request_headers.content_length;

    // A static or a files location answers itself, with no upstream response to
    // put headers on. What `modify_http_headers` add to a response is taken here,
    // while the request the values may be filled from is still in the buffer.
    let own_response_headers = match &location.proxy_pass_to {
        ProxyPassToConfig::Static(_) | ProxyPassToConfig::FilesPath(_) => own_response_headers(
            HttpHeadersReader {
                http_headers: &request_headers,
                payload: h1_reader.loop_buffer.get_data(),
            },
            &end_point_info,
            location,
            http_connection_info,
            &identity,
        ),
        _ => Vec::new(),
    };

    let compiled = h1_reader.compile_headers(
        request_headers,
        H1HeadersKind::Request(&end_point_info, location),
        http_connection_info,
        &identity,
        // Never both: `strip_path` is refused on an MCP location at load time.
        mcp_path(&proxy_pass_to_owned).or(stripped_target.as_deref()),
        dynamic_host_override.as_deref(),
    );
    let is_websocket = match compiled {
        Ok(ws) => ws,
        Err(err) => {
            return respond_error(
                queue_tx,
                http_connection_info,
                Some(&endpoint_for_error),
                err,
            )
            .await
        }
    };

    // Static / files: synthesize the response without an upstream worker.
    if let ProxyPassToConfig::Static(cfg) = &location.proxy_pass_to {
        let mut builder = crate::h1_utils::Http1ResponseBuilder::new(cfg.status_code);
        if let Some(content_type) = cfg.content_type.as_ref() {
            builder = builder.add_content_type(content_type);
        }
        for (name, value) in &own_response_headers {
            builder = builder.add_header(name, value);
        }
        let bytes = builder.build_with_body(&cfg.body);
        let bytes = match encrypt_for_the_client(&end_point_info, bytes).await {
            Ok(bytes) => bytes,
            Err(refusal) => refusal,
        };

        return own_answer
            .send(
                h1_reader,
                queue_tx,
                bytes,
                http_connection_info.access.take(),
            )
            .await;
    }
    if let ProxyPassToConfig::FilesPath(model) = &location.proxy_pass_to {
        // Serve a file from the configured folder (README "Serving the folder
        // with files") — a local one, or one behind a gateway or ssh. Built per
        // request: the source holds no connection, and the location is resolved
        // per request anyway, so a settings reload applies at once.
        let source = crate::http_content_source::FilesContentSource::new(
            model,
            crate::consts::DEFAULT_HTTP_CONNECT_TIMEOUT,
        );
        let location_id = location.id;

        // The request line sits in the compiled head. The query string is not a
        // part of the file name.
        let first_line = h1_reader.h1_headers_builder.get_first_line();
        let (method, path, _query) = first_line.get_verb_path_and_query();

        let mut answer =
            super::answer_files_request(&source, method, path, &own_response_headers).await;

        // An endpoint with keys answers encrypted, and the encryption takes the whole file.
        if !end_point_info.network_keys.is_empty() {
            answer = answer
                .taken_whole(path, end_point_info.buffered_body_limits.max_body)
                .await;
        }

        if let Some((status, failure)) = answer.returned_5xx {
            crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                &endpoint_for_error,
                Some(location_id),
                http_connection_info.connection_ip.get_ip_log(),
                status,
                failure,
            );
        }
        let mut bytes = match encrypt_for_the_client(&end_point_info, answer.bytes).await {
            Ok(bytes) => bytes,
            Err(refusal) => refusal,
        };

        // An ordinary response, a refused path included: the connection goes on
        // and nothing is counted against the source IP.
        let access = http_connection_info.access.take();

        // The length of a big file is in its head already, and that is all a `HEAD` gets.
        if let Some(file) = answer.file.filter(|_| !own_answer.is_to_a_head()) {
            own_answer.complete(&mut bytes);

            let ip = http_connection_info.connection_ip.get_ip_log();
            let (response_tx, response_rx) = mpsc::channel(RESPONSE_CHANNEL_CAPACITY);

            let slot = ResponseSlot {
                events: response_rx,
                write_timeout,
                access,
            };

            if queue_tx.send(slot).await.is_err() {
                return ReaderStep::Close;
            }

            crate::app::spawn_named("h1_file_worker", async move {
                if let Err(err) = super::send_file(bytes, file, response_tx).await {
                    crate::app::APP_CTX.proxy_logs.write(
                        &endpoint_for_error,
                        Some(location_id),
                        ip,
                        format!("a file was not sent to its end: {err}"),
                    );
                }
            });

            return own_answer.skip_body(h1_reader).await;
        }

        return own_answer.send(h1_reader, queue_tx, bytes, access).await;
    }

    let head = h1_reader.h1_headers_builder.as_slice().to_vec();

    // Clone the owned context before the borrows end.
    let location_id = location.id;
    let location = location.clone();
    let mut conn_info = http_connection_info.clone();

    // Where a side - the endpoint or the location - has keys, only what can be decrypted and
    // encrypted is passed on: a websocket's frames are neither.
    let sides = crate::encrypted_location::EncryptionSides {
        client: &end_point_info.network_keys,
        upstream: &location.network_keys,
    };

    if is_websocket && sides.has_keys() {
        return own_answer
            .closing()
            .send(
                h1_reader,
                queue_tx,
                crate::encrypted_location::EncryptedLocationRefusal::websocket_refused()
                    .h1_response(),
                http_connection_info.access.take(),
            )
            .await;
    }

    if is_websocket {
        // Upgrade is terminal for the connection — hand a context back to the
        // connection entry, which reclaims the client write half and tunnels.
        // (No request body on a websocket handshake.)
        conn_info.closes_after_answer = true;

        return ReaderStep::Upgrade(Box::new(UpgradeContext {
            proxy_pass_to: proxy_pass_to_owned,
            end_point_info,
            location,
            http_connection_info: conn_info,
            location_id,
            head,
            write_timeout,
        }));
    }

    // Reserve this request's ordered output slot, then spawn its worker.
    let (response_tx, response_rx) = mpsc::channel::<ResponseEvent>(RESPONSE_CHANNEL_CAPACITY);
    let (body_tx, body_rx) = mpsc::channel::<RequestBodyEvent>(REQUEST_BODY_CHANNEL_CAPACITY);

    if queue_tx
        .send(ResponseSlot {
            events: response_rx,
            write_timeout,
            access: http_connection_info.access.take(),
        })
        .await
        .is_err()
    {
        // Writer is gone — connection is finished.
        return ReaderStep::Close;
    }

    // Keys on a side, and not the same on the other: the body is taken whole and prepared -
    // decrypted, encrypted - before anything goes upstream, and the worker gets it with what to do
    // to the answer. The same keys on both sides, or none: the byte pipe, untouched.
    let (head, content_length, answer, whole_body) = if sides.pass_as_they_are() {
        (head, content_length, None, None)
    } else {
        match super::encrypted::take_and_prepare_request(
            h1_reader,
            &location,
            &end_point_info,
            conn_info.connection_ip.get_ip_log(),
            &response_tx,
            head,
            content_length,
        )
        .await
        {
            Ok(opened) => (
                opened.head,
                opened.content_length,
                Some(opened.answer),
                Some(opened.body),
            ),
            Err(super::encrypted::AnsweredByTheProxy::ConnectionGoesOn) if keep_alive => {
                return ReaderStep::Continue
            }
            Err(_) => return ReaderStep::Close,
        }
    };

    // An h2 upstream gets the request through its h2 pool, everything before this point -
    // the head compiled, the body streamed - is the same as for an h1 one.
    if location.is_remote_content_http1() == Some(false) {
        let content_source = location.h2_upstream(end_point_info.debug).await;

        crate::app::spawn_named(
            "h1_to_h2_upstream_worker",
            run_h2_upstream_request(H2UpstreamRequest {
                content_source,
                is_mcp: proxy_pass_to_owned.is_mcp(),
                end_point_info,
                location,
                http_connection_info: conn_info,
                location_id,
                head,
                request_content_length: content_length,
                is_head: own_answer.is_to_a_head(),
                answer,
                body_rx,
                response_tx,
            }),
        );
    } else {
        crate::app::spawn_named(
            "h1_upstream_worker",
            run_upstream_request(UpstreamRequest {
                pool: pool.clone(),
                proxy_pass_to: proxy_pass_to_owned,
                end_point_info,
                location,
                http_connection_info: conn_info,
                location_id,
                head,
                is_head: own_answer.is_to_a_head(),
                answer,
                body_rx,
                response_tx,
            }),
        );
    }

    // A body taken whole goes to the worker in one piece.
    if let Some(body) = whole_body {
        if !body.is_empty() && body_tx.send(RequestBodyEvent::Chunk(body)).await.is_err() {
            return ReaderStep::Close;
        }

        let _ = body_tx.send(RequestBodyEvent::End).await;

        return if keep_alive {
            ReaderStep::Continue
        } else {
            ReaderStep::Close
        };
    }

    // Stream the request body to the worker, and say when it is over. A body which broke is
    // told by the closed channel alone.
    let mut body_sink = BodyChannelSink::new(body_tx, max_request_body);
    let transferred = h1_reader
        .transfer_body(0, &mut body_sink, content_length)
        .await;

    match transferred {
        Ok(_) => {
            body_sink.finish().await;

            if keep_alive {
                ReaderStep::Continue
            } else {
                ReaderStep::Close
            }
        }
        // Worker gone or client body read failed → connection desynced, close.
        Err(_) => ReaderStep::Close,
    }
}

/// An answer the reader made itself - of a static or a files location - encrypted for the client
/// when the endpoint has keys: with the first of them the pool has. `Err`: the `503` to answer
/// instead, when the pool has none of them.
async fn encrypt_for_the_client(
    end_point_info: &crate::configurations::HttpEndpointInfo,
    response: Vec<u8>,
) -> Result<Vec<u8>, Vec<u8>> {
    if end_point_info.network_keys.is_empty() {
        return Ok(response);
    }

    match crate::app::APP_CTX
        .secure
        .network_key_pool
        .first_of(&end_point_info.network_keys)
    {
        Some(key) => Ok(crate::encrypted_location::encrypt_h1_response(response, &key).await),
        None => Err(
            crate::encrypted_location::EncryptedLocationRefusal::no_key_installed().h1_response(),
        ),
    }
}

/// The end of a request which is refused without a word: the connection is closed, as if nothing
/// were here.
///
/// A load balancer (`load_balancer` of an endpoint) gets a bare `400` first. To it a connection
/// closed with no answer is a failure of this proxy, and it sends nothing, of anybody, to a target
/// which fails.
async fn refuse_without_a_word<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<ReadPart>,
    request_headers: &Http1Headers,
    host: Option<&str>,
    queue_tx: &ResponseQueue,
    http_connection_info: &HttpConnectionInfo,
) -> ReaderStep {
    if !http_connection_info.is_of_a_load_balancer() {
        return ReaderStep::Close;
    }

    let access = access_record(
        request_headers,
        h1_reader.loop_buffer.get_data(),
        &http_connection_info.connection_ip,
        host.unwrap_or_default(),
    );
    let own_answer = OwnAnswer::to(
        request_headers,
        h1_reader.loop_buffer.get_data(),
        false,
        crate::consts::DEFAULT_WRITE_TIMEOUT,
    );
    h1_reader.loop_buffer.commit_read(request_headers.end);

    own_answer
        .send(
            h1_reader,
            queue_tx,
            crate::error_templates::BAD_REQUEST.to_vec(),
            access,
        )
        .await
}

/// The record of a request of `client` for the access log - `None` while the log is off.
fn access_record(
    request_headers: &Http1Headers,
    buffer: &[u8],
    client: &ConnectionIp,
    host: &str,
) -> Option<crate::access_log::AccessRecord> {
    let log = &crate::app::APP_CTX.access_log;

    if !log.is_on() {
        return None;
    }

    let (method, target) = request_headers.get_first_line(buffer).get_verb_and_path();
    log.record(client.get_ip_log(), host, method, target, "HTTP/1.1")
}

/// Answers `400 Bad Request` to a request whose path names its resource in more
/// than one way. An ordinary response, as a files location gives to a path it
/// refuses: the connection goes on and nothing is counted against the source IP.
async fn refuse_the_path<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
    h1_reader: &mut H1Reader<ReadPart>,
    request_headers: &Http1Headers,
    own_answer: OwnAnswer,
    queue_tx: &ResponseQueue,
    http_connection_info: &mut HttpConnectionInfo,
) -> ReaderStep {
    // The head is still in the loop buffer: `compile_headers` drops it on the
    // way to a location, and this request gets to none.
    h1_reader.loop_buffer.commit_read(request_headers.end);

    own_answer
        .send(
            h1_reader,
            queue_tx,
            crate::error_templates::BAD_REQUEST.to_vec(),
            http_connection_info.access.take(),
        )
        .await
}

/// `429 Too Many Requests` of the IP block-list or of a `rate_limit`, with its `Retry-After` - and
/// the end of the connection: a body of the request, if it has one, was not read.
async fn too_many_requests(
    queue_tx: &ResponseQueue,
    write_timeout: Duration,
    retry_after: u64,
    access: Option<crate::access_log::AccessRecord>,
) -> ReaderStep {
    let body = crate::error_templates::generate_layout_body(429, "Too Many Requests", None);

    let mut head = crate::h1_utils::Http1HeadersBuilder::new();
    head.push_response_first_line(429);
    head.push_header("Retry-After", &retry_after.to_string());
    head.push_content_length(body.len());
    head.push_header("Connection", "close");
    head.push_cl_cr();

    let mut response = head.into_bytes();
    response.extend_from_slice(&body);

    let _ = emit_single_response(queue_tx, write_timeout, response, access).await;

    ReaderStep::Close
}

/// Push a single fully-formed response (already-built bytes) as one ordered
/// slot and keep the connection open. Returns `Close` only if the writer is gone.
pub(super) async fn emit_single_response(
    queue_tx: &ResponseQueue,
    write_timeout: Duration,
    bytes: Vec<u8>,
    access: Option<crate::access_log::AccessRecord>,
) -> ReaderStep {
    let (tx, rx) = mpsc::channel::<ResponseEvent>(2);
    if queue_tx
        .send(ResponseSlot {
            events: rx,
            write_timeout,
            access,
        })
        .await
        .is_err()
    {
        return ReaderStep::Close;
    }
    if tx.send(ResponseEvent::Chunk(bytes)).await.is_ok() {
        let _ = tx.send(ResponseEvent::Done).await;
    }
    ReaderStep::Continue
}

/// Push an ordered error response (per `ProxyServerError::error_handling`) and
/// close the connection.
async fn respond_error(
    queue_tx: &ResponseQueue,
    http_connection_info: &HttpConnectionInfo,
    endpoint: Option<&str>,
    err: ProxyServerError,
) -> ReaderStep {
    let handling = err.error_handling();

    if handling.register_ip_failure {
        if let Some(ip) = http_connection_info.connection_ip.get_ip_addr() {
            // Malformed HTTP after a successful TLS handshake — noisy, treat as a
            // soft failure (must accumulate before blocking).
            crate::app::APP_CTX
                .ip_blocklist
                .register_failure(ip, crate::app::FailureSeverity::Soft);
        }
    }

    if let (Some(status), Some(endpoint)) = (handling.status_5xx, endpoint) {
        crate::app::APP_CTX.proxy_logs.write_returned_5xx(
            endpoint,
            None,
            http_connection_info.connection_ip.get_ip_log(),
            status,
            format!("{:?}", err),
        );
    }

    if let Some(page) = handling.page {
        let mut page = page.to_vec();
        say_the_connection_closes(&mut page);

        let (tx, rx) = mpsc::channel::<ResponseEvent>(2);
        if queue_tx
            .send(ResponseSlot {
                events: rx,
                write_timeout: crate::consts::DEFAULT_WRITE_TIMEOUT,
                access: http_connection_info.access.clone(),
            })
            .await
            .is_ok()
            && tx.send(ResponseEvent::Chunk(page)).await.is_ok()
        {
            let _ = tx.send(ResponseEvent::Done).await;
        }
    }

    ReaderStep::Close
}
