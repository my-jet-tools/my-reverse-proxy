use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{HeaderValue, HOST};
use my_http_client::{
    http1::{MyHttpClient, MyHttpClientMetrics, MyHttpRequest, MyHttpResponse},
    MyHttpClientConnector, MyHttpClientError,
};
use rust_extensions::remote_endpoint::{RemoteEndpoint, Scheme};
use tokio::{
    io::{ReadHalf, WriteHalf},
    net::TcpStream,
};

use crate::{
    app::APP_CTX,
    configurations::{dynamic_upstream, DynamicProxyConfig, DynamicUpstreamRefusal},
    http_client_connectors::{HttpConnector, HttpTlsConnector},
    http_proxy_pass::ProxyPassError,
};

use super::{attach_conn_guard, HttpResponse, WebSocketUpgradeStream};

pub struct DynamicProxyContentSource {
    pub config: Arc<DynamicProxyConfig>,
    pub debug: bool,
}

impl DynamicProxyContentSource {
    pub async fn execute(
        &self,
        mut req: http::Request<Full<Bytes>>,
    ) -> Result<HttpResponse, ProxyPassError> {
        let proxy_to_header = req
            .headers_mut()
            .remove("proxy-to")
            .ok_or(ProxyPassError::ProxyToHeaderMissing)?;

        let proxy_to = proxy_to_header
            .to_str()
            .map_err(|_| ProxyPassError::ProxyToHeaderInvalid)?;

        let upstream = dynamic_upstream(proxy_to, &self.config.allowed_hosts).map_err(
            |refusal| match refusal {
                DynamicUpstreamRefusal::Invalid => ProxyPassError::ProxyToHeaderInvalid,
                DynamicUpstreamRefusal::HostNotAllowed => ProxyPassError::ProxyToHostNotAllowed,
            },
        )?;
        let may_be_control_port = upstream.may_be_control_port;
        let endpoint = upstream.endpoint;

        *req.uri_mut() = crate::types::origin_form_of(req.uri());

        let host_value = endpoint.get_host_port();
        req.headers_mut().insert(
            HOST,
            HeaderValue::from_str(host_value.as_str())
                .map_err(|_| ProxyPassError::ProxyToHeaderInvalid)?,
        );

        let endpoint_arc = Arc::new(endpoint);
        let metrics: Arc<dyn MyHttpClientMetrics + Send + Sync + 'static> =
            APP_CTX.prometheus.clone();

        let my_req = MyHttpRequest::from_hyper_request(req).await;

        match endpoint_arc.get_scheme() {
            Some(Scheme::Http) | Some(Scheme::Ws) => {
                let is_control_port = Arc::new(AtomicBool::new(false));
                let connector = UpstreamOfRequestConnector {
                    inner: HttpConnector {
                        remote_endpoint: endpoint_arc.clone(),
                        debug: self.debug,
                    },
                    may_be_control_port,
                    is_control_port: is_control_port.clone(),
                };
                let mut client = MyHttpClient::new_with_metrics(connector, metrics);
                client.set_connect_timeout(self.config.connect_timeout);

                let response = client
                    .do_request(&my_req, self.config.request_timeout)
                    .await;

                if is_control_port.load(Ordering::Relaxed) {
                    return Err(ProxyPassError::ProxyToHostNotAllowed);
                }

                match response? {
                    MyHttpResponse::Response(r) => {
                        // The client owns the upstream connection — tie it to
                        // the body so a streaming response is not cut off when
                        // `execute` returns.
                        Ok(HttpResponse::Response(attach_conn_guard(
                            r,
                            Box::new(client),
                        )))
                    }
                    MyHttpResponse::WebSocketUpgrade {
                        stream,
                        response,
                        disconnection,
                        leftover,
                    } => Ok(HttpResponse::WebSocketUpgrade {
                        stream: Box::new(WebSocketUpgradeStream::TcpStream(stream)),
                        response,
                        disconnection,
                        leftover,
                    }),
                }
            }
            // The control port is plain http: a TLS upstream is never it.
            Some(Scheme::Https) | Some(Scheme::Wss) => {
                let connector = HttpTlsConnector {
                    remote_endpoint: endpoint_arc.clone(),
                    domain_name: None,
                    debug: self.debug,
                };
                let mut client = MyHttpClient::new_with_metrics(connector, metrics);
                client.set_connect_timeout(self.config.connect_timeout);
                match client
                    .do_request(&my_req, self.config.request_timeout)
                    .await?
                {
                    MyHttpResponse::Response(r) => {
                        // The client owns the upstream connection — tie it to
                        // the body so a streaming response is not cut off when
                        // `execute` returns.
                        Ok(HttpResponse::Response(attach_conn_guard(
                            r,
                            Box::new(client),
                        )))
                    }
                    MyHttpResponse::WebSocketUpgrade {
                        stream,
                        response,
                        disconnection,
                        leftover,
                    } => Ok(HttpResponse::WebSocketUpgrade {
                        stream: Box::new(WebSocketUpgradeStream::TlsStream(Box::new(stream))),
                        response,
                        disconnection,
                        leftover,
                    }),
                }
            }
            _ => Err(ProxyPassError::ProxyToHeaderInvalid),
        }
    }
}

/// Connects to the upstream a request names: to anything but the control port of this proxy, unless
/// `allowed_hosts` of the location names it.
struct UpstreamOfRequestConnector {
    inner: HttpConnector,
    may_be_control_port: bool,
    /// Set when the upstream has turned out to be the control port, and may not be.
    is_control_port: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl MyHttpClientConnector<TcpStream> for UpstreamOfRequestConnector {
    fn get_remote_endpoint<'s>(&'s self) -> RemoteEndpoint<'s> {
        self.inner.get_remote_endpoint()
    }

    fn is_debug(&self) -> bool {
        self.inner.is_debug()
    }

    async fn connect(&self) -> Result<TcpStream, MyHttpClientError> {
        let stream = self.inner.connect().await?;

        if !self.may_be_control_port && APP_CTX.control_port.is_other_end_of(&stream) {
            self.is_control_port.store(true, Ordering::Relaxed);

            return Err(MyHttpClientError::CanNotConnectToRemoteHost(
                "it is the control port of this proxy".to_string(),
            ));
        }

        Ok(stream)
    }

    fn reunite(read: ReadHalf<TcpStream>, write: WriteHalf<TcpStream>) -> TcpStream {
        HttpConnector::reunite(read, write)
    }
}
