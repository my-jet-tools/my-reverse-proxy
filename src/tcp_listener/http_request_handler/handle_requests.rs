use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use rust_extensions::StopWatch;

use crate::{
    cloudflare::RequestClient,
    http_proxy_pass::{HttpProxyPass, ProxyPassError},
    tcp_listener::ConnectionCut,
};

/// `client`: who the request is of - see [`RequestClient`]. `cut`: what a request of a `drop`
/// location cuts the connection with.
pub async fn handle_requests(
    req: hyper::Request<hyper::body::Incoming>,
    proxy_pass: &HttpProxyPass,
    client: RequestClient,
    cut: &ConnectionCut,
) -> hyper::Result<hyper::Response<BoxBody<Bytes, String>>> {
    let connection_ip = client.ip;
    let request_host_for_metric: Option<String> = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| req.uri().host().map(|s| s.to_string()))
        .map(|s| {
            let host_no_port = match s.find(':') {
                Some(idx) => &s[..idx],
                None => s.as_str(),
            };
            host_no_port.trim().to_string()
        });

    if let Some(domain) = proxy_pass
        .endpoint_info
        .tracked_domain(request_host_for_metric.as_deref())
    {
        crate::app::APP_CTX.rps.inc_domain(domain);
    }

    let endpoint = proxy_pass.endpoint_info.host_endpoint.as_str();
    let endpoint_debug = crate::app::APP_CTX.debug_flags.is_endpoint_debug(endpoint);
    let ip = connection_ip.get_ip_log();
    let req_str: String = format!("[{}]{}", req.method(), crate::types::LoggedUri(req.uri()));
    let sw = StopWatch::new();
    if endpoint_debug {
        crate::app::APP_CTX.proxy_logs.write(
            endpoint,
            None,
            ip.clone(),
            format!("Req: {}", req_str),
        );
    }

    match proxy_pass
        .send_payload(req, client, proxy_pass.endpoint_info.debug)
        .await
    {
        Ok(response) => {
            // 5xx from the upstream itself is always recorded, so server errors
            // are visible in /api/logs + MCP without enabling debug mode.
            if let Ok(resp) = response.as_ref() {
                if resp.status().is_server_error() {
                    crate::app::APP_CTX.proxy_logs.write(
                        endpoint,
                        None,
                        ip.clone(),
                        format!(
                            "Upstream responded {}: {} {}",
                            resp.status().as_u16(),
                            req_str,
                            sw.duration_as_string()
                        ),
                    );
                }
            }
            if endpoint_debug {
                match response.as_ref() {
                    Ok(response) => {
                        crate::app::APP_CTX.proxy_logs.write(
                            endpoint,
                            None,
                            ip.clone(),
                            format!(
                                "Response: {}->{} {}",
                                req_str,
                                response.status(),
                                sw.duration_as_string()
                            ),
                        );
                    }
                    Err(err) => {
                        crate::app::APP_CTX.proxy_logs.write(
                            endpoint,
                            None,
                            ip.clone(),
                            format!(
                                "Response Error: {}->{} {}",
                                req_str,
                                err,
                                sw.duration_as_string()
                            ),
                        );
                    }
                }
            }

            response
        }
        Err(err) => {
            if endpoint_debug {
                crate::app::APP_CTX.proxy_logs.write(
                    endpoint,
                    None,
                    ip.clone(),
                    format!(
                        "Tech Resp: {}->{:?} {}",
                        req_str,
                        err,
                        sw.duration_as_string()
                    ),
                );
            }
            // A `drop` location is asked for first of all (`drop_if_a_drop_location`); one which
            // got this far is not answered either: the connection is cut without a word.
            if matches!(err, ProxyPassError::DropConnection) {
                cut.cut_now().await;
                return Ok(super::utils::answer_of_a_cut_connection());
            }
            let err_desc = format!("{:?}", err);
            // The description tells of upstreams, files and errors inside: it is for a source of
            // `global_settings.debug_ip`, and only while `show_error_description_on_error_page`
            // is on. Everybody else gets the title alone.
            let show_error_description = crate::app::APP_CTX
                .show_error_description
                .load(std::sync::atomic::Ordering::Relaxed)
                && crate::app::APP_CTX.debug_ip.is_debug_ip(&connection_ip);
            let response = super::utils::generate_tech_page(err, show_error_description);
            // Every proxy-generated 5xx (upstream unreachable / timeout /
            // internal) is always recorded — visible in /api/logs + MCP
            // without enabling debug mode. 4xx tech pages stay debug-only.
            if response.status().is_server_error() {
                crate::app::APP_CTX.proxy_logs.write_returned_5xx(
                    endpoint,
                    None,
                    ip.clone(),
                    response.status().as_u16(),
                    format!("{} {} {}", req_str, err_desc, sw.duration_as_string()),
                );
            }
            Ok(response)
        }
    }
}
