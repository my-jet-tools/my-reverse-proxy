use std::sync::Arc;

use crate::{
    configurations::SslCertificateIdRef, settings_compiled::SettingsCompiled,
    ssl::SslCertificateHolder,
};

/// The certificate `cert_id` of this proxy.
///
/// A host loads the one it serves with. One of `settings` which no host of this proxy uses - it is
/// there for the clients of the gateway server - is loaded here from its source, the first time it
/// is asked for; from then on it is renewed like any other.
pub async fn get_or_load_ssl_certificate(
    settings: Option<&SettingsCompiled>,
    cert_id: SslCertificateIdRef<'_>,
) -> Option<Arc<SslCertificateHolder>> {
    if let Some(loaded) = get_loaded(cert_id).await {
        return Some(loaded);
    }

    if let Err(err) = super::refresh_ssl_certs_from_sources(settings?, cert_id).await {
        println!(
            "TLS certificate '{}' can not be loaded: {err}",
            cert_id.as_str()
        );
        return None;
    }

    get_loaded(cert_id).await
}

async fn get_loaded(cert_id: SslCertificateIdRef<'_>) -> Option<Arc<SslCertificateHolder>> {
    crate::app::APP_CTX
        .ssl_certificates_cache
        .read(|cache| cache.ssl_certs.get(cert_id))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_certificate_no_host_uses_is_loaded_when_it_is_asked_for() {
        const LOADED: &str = "no-host-uses-it";
        const UPLOADED_LATER: &str = "no-host-uses-it-and-no-source";
        const WITHOUT_ITS_FILES: &str = "no-host-uses-it-and-no-files";
        const NOT_OF_THE_SETTINGS: &str = "no-host-uses-it-and-no-settings";

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["no-host.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();

        let dir = std::env::temp_dir().join(format!("mrp-no-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("site.crt"), &cert).unwrap();
        std::fs::write(dir.join("site.key"), key.serialize_pem()).unwrap();

        let source = |name: &str| serde_json::to_string(&dir.join(name)).unwrap();
        let settings = SettingsCompiled {
            ssl_certificates: serde_yaml::from_str(&format!(
                "- id: {LOADED}\n  certificate: {}\n  private_key: {}\n\
                 - id: {UPLOADED_LATER}\n\
                 - id: {WITHOUT_ITS_FILES}\n  certificate: {}\n  private_key: {}\n",
                source("site.crt"),
                source("site.key"),
                source("none.crt"),
                source("none.key"),
            ))
            .unwrap(),
            ..Default::default()
        };

        let get = |cert_id: &'static str| {
            get_or_load_ssl_certificate(Some(&settings), SslCertificateIdRef::new(cert_id))
        };

        let loaded = get(LOADED).await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(loaded.cert_pem, cert.as_bytes());

        // It is one of the loaded ones now: its source is not asked again.
        assert!(Arc::ptr_eq(&loaded, &get(LOADED).await.unwrap()));

        for cert_id in [UPLOADED_LATER, WITHOUT_ITS_FILES, NOT_OF_THE_SETTINGS] {
            assert!(get(cert_id).await.is_none(), "{cert_id}");
        }
    }
}
