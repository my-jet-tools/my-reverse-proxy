use std::sync::Arc;

use my_tls::tokio_rustls::rustls::{
    crypto::CryptoProvider, ClientConfig, ConfigBuilder, Error, ServerConfig,
    SupportedProtocolVersion, WantsVerifier,
};

/// The crypto provider of the process: the one `main` installs before anything speaks TLS. A test
/// which builds a config first installs the same one here.
fn crypto_provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return provider.clone();
    }

    my_tls::install_default_crypto_providers();

    CryptoProvider::get_default()
        .expect("installed right above")
        .clone()
}

/// A client config which speaks `versions` of TLS.
///
/// Fails when the provider has no cipher suite for them.
pub fn client_config_builder(
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, Error> {
    ClientConfig::builder_with_provider(crypto_provider()).with_protocol_versions(versions)
}

/// A server config which speaks `versions` of TLS.
///
/// Fails when the provider has no cipher suite for them.
pub fn server_config_builder(
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, Error> {
    ServerConfig::builder_with_provider(crypto_provider()).with_protocol_versions(versions)
}
