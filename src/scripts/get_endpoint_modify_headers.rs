use crate::{settings::*, settings_compiled::SettingsCompiled};

/// `modify_http_headers` of all the endpoints, of the template of this one, and its own. An error:
/// a name in them is one no header can have.
pub fn get_endpoint_modify_headers(
    settings_model: &SettingsCompiled,
    host_settings: &HostSettings,
) -> Result<HttpEndpointModifyHeadersSettings, String> {
    let template = super::get_endpoint_template(settings_model, host_settings)?;

    let result = HttpEndpointModifyHeadersSettings {
        global_modify_headers_settings: get_global_modify_headers(settings_model),
        template_modify_headers_settings: template
            .and_then(|template| template.modify_http_headers.clone()),
        endpoint_modify_headers_settings: host_settings.endpoint.modify_http_headers.clone(),
    };

    for settings in [
        &result.global_modify_headers_settings,
        &result.template_modify_headers_settings,
        &result.endpoint_modify_headers_settings,
    ]
    .into_iter()
    .flatten()
    {
        settings.check_names()?;
    }

    Ok(result)
}

fn get_global_modify_headers(
    settings_model: &SettingsCompiled,
) -> Option<ModifyHttpHeadersSettings> {
    let global_settings = settings_model.global_settings.as_ref()?;

    let all_endpoints_global_settings = global_settings.all_http_endpoints.as_ref()?;

    let modify_headers = all_endpoints_global_settings.modify_http_headers.clone()?;

    Some(modify_headers)
}
