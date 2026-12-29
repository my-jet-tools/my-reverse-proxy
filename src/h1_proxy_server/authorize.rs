use crate::{
    configurations::*,
    google_auth::SignInOutcome,
    google_sessions::{check_request, CheckedRequest, RequestToCheck},
    h1_utils::*,
    http_proxy_pass::HttpProxyPassIdentity,
    network_stream::*,
};

use rust_extensions::slice_of_u8_utils::SliceOfU8Ext;

use super::*;

/// The values of the first two `X-Api-Key` headers of the request. A request with more than one
/// is refused whatever they are, so a third is never looked for.
fn find_api_key_values<'a>(http_headers: &Http1Headers, data: &'a [u8]) -> [Option<&'a [u8]>; 2] {
    let mut result = [None, None];
    let mut found = 0;

    let mut pos = http_headers.first_line_end + crate::consts::HTTP_CR_LF.len();
    loop {
        let Some(next) = data.find_sequence_pos(crate::consts::HTTP_CR_LF, pos) else {
            return result;
        };
        if next == pos {
            return result;
        }
        if let Some(header) = HttpHeader::new(data, pos, next) {
            if header.is_my_header_name(crate::api_keys::API_KEY_HEADER.as_bytes()) {
                let value_pos = header.get_value();
                result[found] = Some(&data[value_pos.start..value_pos.end]);
                found += 1;

                if found == result.len() {
                    return result;
                }
            }
        }
        pos = next + crate::consts::HTTP_CR_LF.len();
    }
}

impl<TNetworkReadPart: NetworkStreamReadPart + Send + Sync + 'static> H1Reader<TNetworkReadPart> {
    pub async fn authorize(
        &self,
        endpoint_info: &HttpEndpointInfo,
        location: &ProxyPassLocationConfig,
        http_connection_info: &HttpConnectionInfo,
        http_headers: &Http1Headers,
    ) -> Result<Option<HttpProxyPassIdentity>, ProxyServerError> {
        // The connection-level client cert becomes an identity only for
        // endpoints requiring the same CA that verified it: on a cross-`Host`
        // request (coalescing / keep-alive reuse) another vhost's CN must not
        // leak into this endpoint's allowed_users checks or
        // ${CLIENT_CERT_CN} headers.
        let cert_identity = http_connection_info
            .cn_user_name
            .as_ref()
            .filter(|cert| endpoint_info.client_cert_identity_applies(cert))
            .cloned()
            .map(HttpProxyPassIdentity::ClientCert);

        if location.api_keys_auth.is_some() {
            let values = find_api_key_values(http_headers, self.loop_buffer.get_data());

            if !location.api_keys_auth_accepts(
                values.into_iter().flatten(),
                &http_connection_info.connection_ip,
            ) {
                return Err(ProxyServerError::NotAuthorized);
            }
        }

        if let Some(authorize) = endpoint_info.must_be_authorized() {
            match authorize {
                AuthorizationRequired::GoogleAuth(google_auth_settings) => {
                    let headers_reader = HttpHeadersReader {
                        http_headers,
                        payload: self.loop_buffer.get_data(),
                    };

                    let outcome = crate::google_auth::handle_google_auth(
                        &headers_reader,
                        google_auth_settings,
                        endpoint_info,
                    )
                    .await;

                    return match outcome {
                        SignInOutcome::SignedIn(email) => {
                            Ok(Some(HttpProxyPassIdentity::GoogleUser(email)))
                        }
                        SignInOutcome::NotAllowed => Err(ProxyServerError::NotAuthorized),
                        SignInOutcome::Page(page) => {
                            Err(ProxyServerError::HttpResponse(page.h1_response()))
                        }
                    };
                }
                AuthorizationRequired::GoogleSession(google_auth_id) => {
                    let payload = self.loop_buffer.get_data();
                    let (method, _) = http_headers.get_first_line(payload).get_verb_and_path();

                    let request = RequestToCheck {
                        endpoint: endpoint_info,
                        connection_ip: &http_connection_info.connection_ip,
                        method,
                        authorization: http_headers
                            .find_header_value_str(payload, b"authorization"),
                        request: &HttpHeadersReader {
                            http_headers,
                            payload,
                        },
                    };

                    return match check_request(google_auth_id, &request) {
                        CheckedRequest::Of(email) => {
                            Ok(Some(HttpProxyPassIdentity::GoogleUser(email)))
                        }
                        CheckedRequest::Answered(response) => {
                            Err(ProxyServerError::OwnAnswer(response.h1_response()))
                        }
                    };
                }
                AuthorizationRequired::ClientCertificate => {
                    return Ok(cert_identity);
                }
            };
        }

        Ok(cert_identity)
    }
}
