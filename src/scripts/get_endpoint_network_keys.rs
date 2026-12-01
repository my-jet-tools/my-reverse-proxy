use crate::settings::HostSettings;

/// `network_key` of the endpoint: the ids of the keys of the pool its client side is encrypted
/// with. Empty: none. Only the endpoint's own - a location's keys are of its upstream side, and a
/// template gives none.
pub fn get_endpoint_network_keys(host_settings: &HostSettings) -> Result<Vec<String>, String> {
    match host_settings.endpoint.network_key.as_ref() {
        Some(network_key) => network_key.ids().map_err(|err| format!("endpoint: {err}")),
        None => Ok(Vec::new()),
    }
}
