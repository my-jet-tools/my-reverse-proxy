use crate::{settings::HostSettings, settings_compiled::SettingsCompiled};

/// `network_key` of the endpoint - or of its template: the ids of the keys of the pool every
/// location of the endpoint takes, unless it names keys of its own or `none`. Empty: none - not
/// given, or `none`, which takes away the one of the template.
pub fn get_endpoint_network_keys(
    settings_model: &SettingsCompiled,
    host_settings: &HostSettings,
) -> Result<Vec<String>, String> {
    let network_key = super::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.network_key.as_ref(),
        |templates| templates.network_key.as_ref(),
    )?;

    match network_key {
        Some(network_key) => Ok(network_key
            .ids()
            .map_err(|err| format!("endpoint: {err}"))?
            .unwrap_or_default()),
        None => Ok(Vec::new()),
    }
}
