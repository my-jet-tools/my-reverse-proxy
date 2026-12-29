use bytes::Bytes;
use http_body_util::Full;

use crate::{
    http_content_source::static_content::*, http_content_source::*, http_proxy_pass::ProxyPassError,
};

use super::*;

pub enum HttpProxyPassContentSource {
    #[cfg(unix)]
    UnixHttp1(UnixHttp1ContentSource),
    Http1(Http1ContentSource),
    Https1(Https1ContentSource),
    Http2(Http2ContentSource),
    #[cfg(unix)]
    UnixHttp2(UnixHttp2ContentSource),
    Https2(Https2ContentSource),
    Http1OverGateway(Http1OverGatewayContentSource),
    Http2OverGateway(Http2OverGatewayContentSource),
    Http1OverSsh(Http1OverSshContentSource),
    Http2OverSsh(Http2OverSshContentSource),
    Files(FilesContentSource),
    Static(StaticContentSrc),
    Drop,
    DynamicProxy(DynamicProxyContentSource),
}

impl HttpProxyPassContentSource {
    /// Whether this upstream can take the request body as a stream of frames
    /// instead of one buffer. h2 only: it is the h2 client that has a streamed
    /// send, and h2 needs no chunked framing to carry a body whose length is not
    /// known up front.
    pub fn can_stream_request_body(&self) -> bool {
        match self {
            Self::Http2(_)
            | Self::Https2(_)
            | Self::Http2OverSsh(_)
            | Self::Http2OverGateway(_) => true,
            // An arm of its own: a cfg can not be put on one alternative of a pattern.
            #[cfg(unix)]
            Self::UnixHttp2(_) => true,
            _ => false,
        }
    }

    /// Send a request whose body is forwarded frame by frame. Only reached for a
    /// source that answered `true` to [`Self::can_stream_request_body`] — the
    /// request builder asks before it decides not to collect the body.
    pub async fn send_streamed_request(
        &self,
        req: hyper::Request<crate::my_http2_client::HyperRequestBody>,
        content_size: Option<usize>,
    ) -> Result<HttpResponse, ProxyPassError> {
        match self {
            Self::Http2(model) => model.execute_streamed(req, content_size).await,
            Self::Https2(model) => model.execute_streamed(req, content_size).await,
            #[cfg(unix)]
            Self::UnixHttp2(model) => model.execute_streamed(req, content_size).await,
            Self::Http2OverSsh(model) => model.execute_streamed(req, content_size).await,
            Self::Http2OverGateway(model) => model.execute_streamed(req, content_size).await,
            _ => Err(ProxyPassError::UpstreamUnavailable),
        }
    }

    pub async fn send_request(
        &self,
        req: hyper::Request<Full<Bytes>>,
    ) -> Result<HttpResponse, ProxyPassError> {
        match self {
            Self::Http1(model) => model.execute(req).await,
            #[cfg(unix)]
            Self::UnixHttp2(model) => model.execute(req).await,
            #[cfg(unix)]
            Self::UnixHttp1(model) => model.execute(req).await,
            Self::Https1(model) => model.execute(req).await,
            Self::Http2(model) => model.execute(req).await,
            Self::Https2(model) => model.execute(req).await,
            Self::Http1OverSsh(model) => model.execute(req).await,
            Self::Http2OverSsh(model) => model.execute(req).await,
            Self::Http1OverGateway(model) => model.execute(req).await,
            Self::Http2OverGateway(model) => model.execute(req).await,
            Self::Files(source) => source.execute(req).await,
            Self::Static(model) => model.execute(req).await,
            Self::Drop => {
                println!(
                    "DROP location hit: {} {} (Host: {:?}) -> connection dropped",
                    req.method(),
                    crate::types::LoggedUri(req.uri()),
                    req.headers()
                        .get(hyper::header::HOST)
                        .and_then(|v| v.to_str().ok())
                );
                Err(ProxyPassError::DropConnection)
            }
            Self::DynamicProxy(model) => model.execute(req).await,
        }
    }
}
