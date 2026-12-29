use std::sync::Arc;

use crate::{settings::HostSettings, settings_compiled::SettingsCompiled};

use super::*;

pub struct TcpEndpointHostConfig {
    pub host_endpoint: EndpointHttpHostString,
    pub remote_host: Arc<MyReverseProxyRemoteEndpoint>,
    pub debug: bool,
    pub ip_white_list_id: Option<String>,
    /// `whitelisted_ip` of the location - a tcp endpoint has one. A connection has to be in
    /// this list as well as in the list of the endpoint.
    pub location_ip_white_list_id: Option<String>,
    /// `whitelisted_country` of the endpoint, or of its template.
    pub country_white_list: Option<Arc<crate::types::CountryWhiteList>>,
    /// `whitelisted_country` of the location: a connection has to come from a country of this
    /// list as well as of the list of the endpoint.
    pub location_country_white_list: Option<Arc<crate::types::CountryWhiteList>>,
    /// Transport read/write idle timeouts (resolved cascade: global → endpoint).
    pub timeouts: crate::types::HttpTimeouts,
    /// `Some`: the endpoint was given an access setting it can not apply, and serves nobody.
    pub not_served_reason: Option<NotServedReason>,
    /// The host came from a url of `real_time_configurations`: see `HttpEndpointInfo::dynamic_host`.
    pub dynamic_host: bool,
}

impl TcpEndpointHostConfig {
    pub async fn new(
        settings_model: &SettingsCompiled,
        host_endpoint: EndpointHttpHostString,
        host_settings: &HostSettings,
    ) -> Result<Self, String> {
        let Some(location_settings) = host_settings.locations.first() else {
            return Err(format!(
                "No location found for tcp host {}",
                host_endpoint.as_str()
            ));
        };

        let Some(remote_host) = location_settings.proxy_pass_to.as_ref() else {
            return Err("proxy_pass_to is required for tcp location type".to_string());
        };

        // Only the first location is served, and the setting is wrong on any of them: every
        // location is looked at.
        if let Some(location) = host_settings
            .locations
            .iter()
            .find(|location| location.get_strip_path())
        {
            return Err(format!(
                "Endpoint '{}' is 'type: tcp', a forward of bytes with no HTTP layer, so \
                 'strip_path' of its location '{}' has no meaning - there is no request path to \
                 cut. Remove 'strip_path'",
                host_endpoint.as_str(),
                location.path.as_deref().unwrap_or("/")
            ));
        }

        refuse_a_guard_of_another_layer(settings_model, &host_endpoint, host_settings)?;
        crate::scripts::refuse_settings_of_requests(host_endpoint.as_str(), "tcp", host_settings)?;

        if !crate::scripts::get_endpoint_network_keys(host_settings)?.is_empty() {
            return Err(format!(
                "Endpoint '{}' is 'type: tcp', a forward of bytes with no HTTP layer, so its \
                 'network_key' has no meaning - there is no body to decrypt. Remove 'network_key'",
                host_endpoint.as_str()
            ));
        }

        if let Some(location) = host_settings
            .locations
            .iter()
            .find(|location| location.network_key.is_some())
        {
            return Err(format!(
                "Endpoint '{}' is 'type: tcp', a forward of bytes with no HTTP layer, so \
                 'network_key' of its location '{}' has no meaning - there is no body to \
                 decrypt. Remove 'network_key'",
                host_endpoint.as_str(),
                location.path.as_deref().unwrap_or("/")
            ));
        }

        let ip_white_list_id =
            crate::scripts::get_endpoint_white_listed_ip(settings_model, host_settings).await?;

        // The list the location names is loaded the same way as the one of the endpoint, and
        // has to be declared just the same.
        let location_ip_white_list_id = match location_settings.whitelisted_ip.as_ref() {
            Some(ip_list_id) => {
                crate::scripts::refresh_ip_list_from_settings(settings_model, ip_list_id).await?;
                Some(ip_list_id.to_string())
            }
            None => None,
        };

        let country_white_list =
            crate::scripts::get_endpoint_whitelisted_country(settings_model, host_settings)?;

        let location_country_white_list =
            crate::scripts::get_location_whitelisted_country(settings_model, location_settings)?;

        let not_served_reason = access_settings_a_tcp_endpoint_can_not_apply(
            settings_model,
            &host_endpoint,
            host_settings,
        )?;

        let remote_host =
            MyReverseProxyRemoteEndpoint::try_parse(remote_host.as_str(), settings_model).await?;

        // Through a gateway it is the far side which connects to the socket, and it is refused
        // all the same: a settings file which names a unix socket does not load here.
        #[cfg(not(unix))]
        if remote_host.is_unix_socket() {
            return Err(format!(
                "Endpoint '{}': proxy_pass_to '{}' is a unix socket: {}",
                host_endpoint.as_str(),
                location_settings
                    .proxy_pass_to
                    .as_deref()
                    .unwrap_or_default(),
                crate::consts::UNIX_SOCKETS_NOT_SUPPORTED
            ));
        }

        // Transport timeout cascade for this tcp endpoint: global → endpoint.
        let resolved = settings_model
            .get_global_timeouts()
            .overriden_by(&host_settings.endpoint.timeouts)
            .resolve();
        let timeouts = crate::types::HttpTimeouts {
            read_timeout: resolved.read_timeout,
            write_timeout: resolved.write_timeout,
        };

        let dynamic_host = settings_model.is_dynamic_host(host_endpoint.as_str());

        let result = Self {
            host_endpoint,
            remote_host: remote_host.into(),
            debug: host_settings.endpoint.get_debug(),
            ip_white_list_id,
            location_ip_white_list_id,
            country_white_list,
            location_country_white_list,
            timeouts,
            not_served_reason,
            dynamic_host,
        };

        Ok(result)
    }
}

/// A tcp endpoint forwards bytes. It does no TLS handshake of its own, in which a client
/// certificate could be asked for, and has no requests, in which an access token of `oauth` could
/// come. An endpoint which names one of the two - or whose template does - is refused, as the
/// other types which can not apply them are: it must not quietly serve everybody.
fn refuse_a_guard_of_another_layer(
    settings_model: &SettingsCompiled,
    host_endpoint: &EndpointHttpHostString,
    host_settings: &HostSettings,
) -> Result<(), String> {
    let client_certificate_ca = crate::scripts::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.client_certificate_ca.as_ref(),
        |templates| templates.client_certificate_ca.as_ref(),
    )?;

    if client_certificate_ca.is_some() {
        return Err(format!(
            "Endpoint '{}' is 'type: tcp', a raw byte bridge with no TLS layer of its own, so \
             'client_certificate_ca' can not be applied to it - the endpoint would pass every \
             client through unverified. Use 'type: https' / 'type: https2', or remove \
             'client_certificate_ca'",
            host_endpoint.as_str()
        ));
    }

    let oauth = crate::scripts::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.oauth.as_ref(),
        |templates| templates.oauth.as_ref(),
    )?;

    if oauth.is_some() {
        return Err(format!(
            "Endpoint '{}' is 'type: tcp', a forward of bytes with no HTTP layer, so 'oauth' can \
             not be applied to it - the endpoint would serve everybody. Use 'type: https' / \
             'type: https2', or remove 'oauth'",
            host_endpoint.as_str()
        ));
    }

    Ok(())
}

/// A tcp endpoint forwards bytes: there is no request in which it could look for a header or
/// a session. `api_keys_auth`, `google_auth` and `allowed_users` load, and the endpoint serves
/// nobody: see [`NotServedReason`]. Its `whitelisted_ip` and `whitelisted_country` - of the
/// endpoint and of the location - it checks by the address of the connection.
fn access_settings_a_tcp_endpoint_can_not_apply(
    settings_model: &SettingsCompiled,
    host_endpoint: &EndpointHttpHostString,
    host_settings: &HostSettings,
) -> Result<Option<NotServedReason>, String> {
    let mut settings = Vec::new();

    if crate::scripts::endpoint_has_api_keys_auth(settings_model, host_settings)? {
        settings.push("api_keys_auth");
    }

    let google_auth = crate::scripts::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.google_auth.as_ref(),
        |templates| templates.google_auth.as_ref(),
    )?;

    if google_auth.is_some() {
        settings.push("google_auth");
    }

    if host_settings.endpoint.allowed_users.is_some() {
        settings.push("allowed_users");
    }

    // Cloudflare proxies HTTP: the client of a request through it is told in a header. Not set,
    // it asks nothing of the endpoint: a connection is taken as it came.
    if host_settings.endpoint.get_cloudflare() == crate::cloudflare::CloudflareMode::Always {
        settings.push("cloudflare");
    }

    if host_settings.endpoint.request_with_header_only.is_some() {
        settings.push("request_with_header_only");
    }

    Ok(NotServedReason::new(
        host_endpoint.as_str(),
        "tcp",
        &settings,
        "a forward of bytes with no HTTP layer",
        "remove the setting, or use an http type of endpoint",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `locations`: the `locations:` list as a settings file writes it.
    async fn compile(locations: &str) -> Result<TcpEndpointHostConfig, String> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: tcp\nlocations:\n{locations}"
        ))
        .unwrap();

        TcpEndpointHostConfig::new(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("8000".to_string()).unwrap(),
            &host_settings,
        )
        .await
    }

    #[tokio::test]
    async fn strip_path_on_any_location_of_a_tcp_endpoint_is_refused() {
        for locations in [
            "- proxy_pass_to: 127.0.0.1:9000\n  strip_path: true\n",
            // Only the first location is served: the second one is looked at all the same.
            "- proxy_pass_to: 127.0.0.1:9000\n- path: /x/\n  proxy_pass_to: 127.0.0.1:9001\n  strip_path: true\n",
        ] {
            let Err(err) = compile(locations).await else {
                panic!("{locations}: strip_path is accepted");
            };

            assert!(
                err.contains("'type: tcp'") && err.contains("'strip_path'"),
                "{locations}: {err}"
            );
        }

        compile("- proxy_pass_to: 127.0.0.1:9000\n").await.unwrap();
        compile("- proxy_pass_to: 127.0.0.1:9000\n  strip_path: false\n")
            .await
            .unwrap();
    }

    /// Neither is left out without a word, in the settings of the endpoint or of its template: the
    /// endpoint would serve everybody.
    #[tokio::test]
    async fn oauth_and_a_client_certificate_of_a_tcp_endpoint_are_refused() {
        for setting in ["oauth", "client_certificate_ca"] {
            let mut settings = SettingsCompiled::default();
            settings.endpoint_templates.insert(
                "guarded".to_string(),
                my_settings_reader::serde_yaml::from_str(&format!("{setting}: some_id")).unwrap(),
            );

            for endpoint_line in [format!("{setting}: some_id"), "template_id: guarded".into()] {
                let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(
                    &format!(
                        "endpoint:\n  type: tcp\n  {endpoint_line}\nlocations:\n- proxy_pass_to: 127.0.0.1:9000\n"
                    ),
                )
                .unwrap();

                let Err(err) = TcpEndpointHostConfig::new(
                    &settings,
                    EndpointHttpHostString::new("8000".to_string()).unwrap(),
                    &host_settings,
                )
                .await
                else {
                    panic!("{endpoint_line}: accepted");
                };

                assert!(
                    err.contains("'type: tcp'") && err.contains(&format!("'{setting}'")),
                    "{endpoint_line}: {err}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rate_limit_of_a_tcp_endpoint_is_refused() {
        let Err(err) = compile("- proxy_pass_to: 127.0.0.1:9000\n  rate_limit: 10/s\n").await
        else {
            panic!("rate_limit of a tcp endpoint is accepted");
        };

        assert!(
            err.contains("'type: tcp'") && err.contains("'rate_limit'"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn network_key_of_a_tcp_endpoint_is_refused() {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(
            "endpoint:\n  type: tcp\n  network_key: orders\nlocations:\n- proxy_pass_to: 127.0.0.1:9000\n",
        )
        .unwrap();

        let Err(err) = TcpEndpointHostConfig::new(
            &SettingsCompiled::default(),
            EndpointHttpHostString::new("8000".to_string()).unwrap(),
            &host_settings,
        )
        .await
        else {
            panic!("network_key of a tcp endpoint is accepted");
        };

        assert!(
            err.contains("'type: tcp'") && err.contains("'network_key'"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn network_key_on_any_location_of_a_tcp_endpoint_is_refused() {
        for locations in [
            "- proxy_pass_to: 127.0.0.1:9000\n  network_key: orders\n",
            "- proxy_pass_to: 127.0.0.1:9000\n- path: /x/\n  proxy_pass_to: 127.0.0.1:9001\n  network_key: [orders]\n",
        ] {
            let Err(err) = compile(locations).await else {
                panic!("{locations}: network_key is accepted");
            };

            assert!(
                err.contains("'type: tcp'") && err.contains("'network_key'"),
                "{locations}: {err}"
            );
        }
    }
}
