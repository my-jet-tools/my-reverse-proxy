use std::sync::Arc;

use my_tls::tokio_rustls;

use tokio_rustls::rustls::{ConfigBuilder, ServerConfig, WantsVerifier};

use super::*;
use crate::configurations::*;

use super::MyClientCertVerifier;

/// Why building the TLS `ServerConfig` for an endpoint failed.
pub enum CreateConfigError {
    /// The endpoint is configured but its certificate (or client-cert CA) is not loaded yet —
    /// e.g. a manually-provided cert that is still arriving in the background. Expected and
    /// transient: cut the connection, but do not penalise the client. Carries the endpoint host
    /// so the rejection can be surfaced in that endpoint's debug log.
    CertificateUnavailable {
        endpoint_host: String,
        message: String,
    },
    /// Any other misconfiguration.
    Other(String),
}

pub async fn create_config(
    configuration: Arc<HttpListenPortConfiguration>,
    server_name: &str,
    endpoint_port: u16,
) -> Result<
    (
        ServerConfig,
        Arc<HttpEndpointInfo>,
        Option<Arc<ClientCertCell>>,
    ),
    CreateConfigError,
> {
    let ssl_cert_result = configuration.get_ssl_certificate(server_name);

    if ssl_cert_result.is_none() {
        return Err(CreateConfigError::Other(format!(
            "No ssl certificate found for server_name: {}",
            server_name
        )));
    }

    let (ssl_cert_id, http_endpoint_info) = ssl_cert_result.unwrap();

    let (ssl_cert_key, client_cert_ca) = if ssl_cert_id.as_str()
        == crate::self_signed_cert::SELF_SIGNED_CERT_NAME
    {
        let client_ca = crate::app::APP_CTX
            .ssl_certificates_cache
            .read(|app_config| {
                let client_cert_ca = if let Some(client_cert_ca_id) =
                    http_endpoint_info.client_certificate_id.as_ref()
                {
                    if let Some(client_cert_ca) = app_config.client_ca.get(client_cert_ca_id.into())
                    {
                        Some(client_cert_ca)
                    } else {
                        return Err(CreateConfigError::CertificateUnavailable {
                            endpoint_host: http_endpoint_info.as_str().to_string(),
                            message: format!(
                                "Client certificate ca [{}] not found for endpoint: {}",
                                client_cert_ca_id.as_str(),
                                endpoint_port
                            ),
                        });
                    }
                } else {
                    None
                };

                Ok(client_cert_ca)
            })
            .await?;

        let certified_key = crate::app::APP_CTX.self_signed_cert.clone();
        (certified_key, client_ca)
    } else {
        crate::app::APP_CTX
            .ssl_certificates_cache
            .read(|app_config| {
                let ssl_cert = app_config.ssl_certs.get(ssl_cert_id);

                if ssl_cert.is_none() {
                    return Err(CreateConfigError::CertificateUnavailable {
                        endpoint_host: http_endpoint_info.as_str().to_string(),
                        message: format!(
                            "No ssl certificate found with id: {}",
                            ssl_cert_id.as_str()
                        ),
                    });
                }

                let ssl_cert_holder = ssl_cert.unwrap();

                let client_cert_ca = if let Some(client_cert_ca_id) =
                    http_endpoint_info.client_certificate_id.as_ref()
                {
                    if let Some(client_cert_ca) = app_config.client_ca.get(client_cert_ca_id.into())
                    {
                        Some(client_cert_ca)
                    } else {
                        return Err(CreateConfigError::CertificateUnavailable {
                            endpoint_host: http_endpoint_info.as_str().to_string(),
                            message: format!(
                                "Client certificate ca [{}] not found for endpoint: {}",
                                client_cert_ca_id.as_str(),
                                endpoint_port
                            ),
                        });
                    }
                } else {
                    None
                };

                Ok((ssl_cert_holder.ssl_cert.get_certified_key(), client_cert_ca))
            })
            .await?
    };

    if let Some(client_cert_ca) = client_cert_ca {
        let client_cert_cell = Arc::new(ClientCertCell::new());

        // client_cert_ca was resolved from this endpoint's client_certificate_id
        // above, so the id is always present here.
        let ca_id = http_endpoint_info
            .client_certificate_id
            .as_ref()
            .unwrap()
            .as_str()
            .to_string();

        let client_cert_verifier = Arc::new(MyClientCertVerifier::new(
            client_cert_cell.clone(),
            client_cert_ca,
            ca_id,
            endpoint_port,
            http_endpoint_info.client_certificate_unlimited_expiration,
        ));

        let mut server_config = server_config_builder(&http_endpoint_info)?
            .with_client_cert_verifier(client_cert_verifier)
            .with_cert_resolver(Arc::new(MyCertResolver::new(ssl_cert_key)));

        //.with_cert_resolver(Arc::new(MyCertResolver::new(certified_key)));

        server_config.alpn_protocols =
            get_alpn_protocol(!http_endpoint_info.listen_endpoint_type.is_http1_or_mcp());

        // No session resumption here: the config keeps the session cache it was built with,
        // empty and dropped with the connection, and makes no tickets. Every connection is a
        // full handshake, so the client certificate is verified - and reaches the request
        // handler - every time (see `TlsSessionResumption::apply_to`).
        return Ok((server_config, http_endpoint_info, Some(client_cert_cell)));
    }

    let mut server_config = server_config_builder(&http_endpoint_info)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MyCertResolver::new(ssl_cert_key)));

    server_config.alpn_protocols =
        get_alpn_protocol(!http_endpoint_info.listen_endpoint_type.is_http1_or_mcp());

    crate::app::APP_CTX
        .tls_session_resumption
        .apply_to(&mut server_config);

    Ok((server_config, http_endpoint_info, None))
}

/// The versions of TLS an endpoint speaks - its `tls_min_version` and up.
fn server_config_builder(
    http_endpoint_info: &HttpEndpointInfo,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, CreateConfigError> {
    crate::ssl::server_config_builder(http_endpoint_info.tls_min_version.protocol_versions())
        .map_err(|err| {
            CreateConfigError::Other(format!(
                "Can not speak TLS on endpoint {}: {err}",
                http_endpoint_info.as_str()
            ))
        })
}

fn get_alpn_protocol(https2: bool) -> Vec<Vec<u8>> {
    if https2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    }
}
