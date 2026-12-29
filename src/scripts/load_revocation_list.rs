use my_ssh::ssh_settings::OverSshConnectionSettings;
use my_tls::crl::CrlRecord;

use crate::{settings::ClientCertificateCaSettings, tcp_listener::https::ClientCertificateCa};

/// What `revocation_list:` of the entry of `ca` has now, and the source it was read from - `None`
/// when the entry has none.
pub async fn load_revocation_list(
    configured: &ClientCertificateCaSettings,
    ca: &ClientCertificateCa,
) -> Result<Option<(Vec<CrlRecord>, OverSshConnectionSettings)>, String> {
    let ca_id = configured.id.as_str();

    let Some(revocation_list) = configured.get_revocation_list() else {
        return Ok(None);
    };

    let crl_file_src = super::ssh::parse_over_ssh(revocation_list).map_err(|err| {
        format!("Client certificate ca '{ca_id}' declares an invalid revocation list source: {err}")
    })?;

    let crl = super::load_file(&crl_file_src, crate::consts::DEFAULT_HTTP_CONNECT_TIMEOUT)
        .await
        .map_err(|err| {
            format!(
                "Client certificate ca '{ca_id}' declares 'revocation_list: {revocation_list}' which can not be read: {err}"
            )
        })?;

    let crl = ca.read_revocation_list(crl.as_slice()).map_err(|err| {
        format!(
            "Client certificate ca '{ca_id}' declares 'revocation_list: {revocation_list}' which can not be used: {err}"
        )
    })?;

    Ok(Some((crl, crl_file_src)))
}
