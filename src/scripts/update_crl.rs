use my_ssh::ssh_settings::OverSshConnectionSettings;

use crate::configurations::SslCertificateIdRef;

/// Reads the revocation list of the ca `id` anew. When it can not be read, or is not of the ca, the
/// ca keeps the one it has.
pub async fn update_crl(id: &str, file_source: &OverSshConnectionSettings) {
    let ca = crate::app::APP_CTX
        .ssl_certificates_cache
        .read(|config| config.client_ca.get(SslCertificateIdRef::new(id)))
        .await;

    let Some(ca) = ca else {
        return;
    };

    let crl = super::load_file(file_source, crate::consts::DEFAULT_HTTP_CONNECT_TIMEOUT)
        .await
        .and_then(|content| ca.read_revocation_list(&content));

    let crl = match crl {
        Ok(crl) => crl,
        Err(err) => {
            println!(
                "The revocation list of client certificate ca '{id}' is not updated, and the one it has stays: {err}"
            );
            return;
        }
    };

    crate::app::APP_CTX
        .ssl_certificates_cache
        .write(|config| config.client_ca.update_crl(id, file_source, &ca, crl))
        .await;
}
