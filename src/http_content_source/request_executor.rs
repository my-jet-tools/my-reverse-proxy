use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt};
use my_http_server::WebContentType;

use crate::http_proxy_pass::ProxyPassError;

use super::ContentBody;

pub struct RequestExecutorResult {
    pub status_code: u16,
    pub content_type: Option<WebContentType>,
    pub body: ContentBody,
}

impl RequestExecutorResult {
    /// There is no such file in a files location.
    pub fn not_found() -> Self {
        Self {
            status_code: 404,
            content_type: None,
            body: b"Not found".to_vec().into(),
        }
    }

    /// The path of a request did not pass the check: the one every request passes before a
    /// location is looked for, or the one of a files location.
    pub fn bad_request() -> Self {
        Self {
            status_code: 400,
            content_type: Some(WebContentType::Text),
            body: b"Bad Request".to_vec().into(),
        }
    }
}

impl From<RequestExecutorResult> for hyper::Response<BoxBody<Bytes, String>> {
    fn from(val: RequestExecutorResult) -> Self {
        let mut builder = hyper::Response::builder().status(val.status_code);

        if let Some(content_type) = val.content_type {
            builder = builder.header("Content-Type", content_type.as_str());
        }

        let body = match val.body {
            ContentBody::Whole(content) => http_body_util::Full::new(Bytes::from(content))
                .map_err(crate::to_hyper_error)
                .boxed(),
            ContentBody::File(file) => file.boxed(),
        };

        builder.body(body).unwrap()
    }
}
#[async_trait::async_trait]
pub trait RequestExecutor {
    async fn execute_request(&self) -> Result<RequestExecutorResult, ProxyPassError>;
}
