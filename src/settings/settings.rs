use std::collections::HashMap;

use super::*;
use crate::types::ProtectedString;
use serde::*;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct SettingsModel {
    /// Not required in any file: the hosts may all be in the files the main one includes, and a
    /// file may hold nothing but certificates or variables. `hosts:` with nothing under it is no
    /// hosts as well.
    #[serde(default, deserialize_with = "null_as_default")]
    pub hosts: HashMap<String, HostSettings>,
    pub include: Option<Vec<String>>,
    pub dynamic_configurations_file: Option<String>,
    /// More hosts and api keys, read from urls on a timer: see
    /// [`RealTimeConfigurationsSettings`].
    pub real_time_configurations: Option<RealTimeConfigurationsSettings>,
    /// Renamed to `real_time_configurations`. Read only to refuse the settings with a word on
    /// what it is called now, rather than leave its hosts out without one.
    pub dynamic_hosts: Option<my_settings_reader::serde_yaml::Value>,
    /// Sets of keys by their ids - what `api_keys_auth` of an endpoint or a location names. See
    /// [`crate::api_keys`].
    pub api_keys: Option<HashMap<String, Vec<ProtectedString>>>,
    pub variables: Option<HashMap<String, ProtectedString>>,
    pub ssl_certificates: Option<Vec<SslCertificatesSettingsModel>>,
    pub client_certificate_ca: Option<Vec<ClientCertificateCaSettings>>,
    pub global_settings: Option<GlobalSettings>,
    pub g_auth: Option<HashMap<String, GoogleAuthSettings>>,
    pub oauth: Option<HashMap<String, OAuthSettings>>,
    pub ssh: Option<HashMap<String, SshConfigSettings>>,
    pub endpoint_templates: Option<HashMap<String, EndpointTemplateSettings>>,
    pub allowed_users: Option<HashMap<String, Vec<String>>>,
    pub ip_white_lists: Option<HashMap<String, Vec<String>>>,
    /// Lists of countries by their ids - what `whitelisted_country` of an endpoint or a location
    /// names. See [`crate::types::CountryWhiteList`].
    pub country_white_lists: Option<HashMap<String, Vec<String>>>,
    pub gateway_server: Option<GatewayServerSettings>,
    pub gateway_clients: Option<HashMap<String, GatewayClientSettings>>,
}

impl SettingsModel {
    pub async fn load_async(file_name: Option<&str>) -> Result<Self, String> {
        let file_name = resolve_file_name(file_name)?;
        let file_content = read_file_async(file_name.as_str()).await?;
        Self::from_yaml(file_name.as_str(), &file_content)
    }

    pub fn load(file_name: Option<&str>) -> Result<Self, String> {
        let file_name = resolve_file_name(file_name)?;
        let file_content = read_file(file_name.as_str())?;
        Self::from_yaml(file_name.as_str(), &file_content)
    }

    /// Loads the dynamic settings file. A blank file (empty, or nothing but spaces
    /// and line breaks) is not parsed at all and yields `None` — it holds no data.
    pub async fn load_dynamic_async(file_name: &str) -> Result<Option<Self>, String> {
        let file_name = resolve_file_name(Some(file_name))?;
        let file_content = read_file_async(file_name.as_str()).await?;
        Self::from_dynamic_yaml(file_name.as_str(), &file_content)
    }

    pub fn load_dynamic(file_name: &str) -> Result<Option<Self>, String> {
        let file_name = resolve_file_name(Some(file_name))?;
        let file_content = read_file(file_name.as_str())?;
        Self::from_dynamic_yaml(file_name.as_str(), &file_content)
    }

    #[cfg(test)]
    pub fn parse_for_tests(content: &str) -> Self {
        Self::from_yaml("test", content.as_bytes()).unwrap()
    }

    /// True if the content is empty or consists only of whitespace (spaces, tabs, line breaks).
    pub fn is_blank_content(content: &[u8]) -> bool {
        content.iter().all(|b| b.is_ascii_whitespace())
    }

    /// The secure settings of the store: the schema of the settings file, merged like the dynamic
    /// settings file; a blank document holds nothing. The error quotes no value of the document
    /// ([`super::reading_error`]).
    pub fn parse_secure_settings(content: &str) -> Result<Option<Self>, String> {
        if Self::is_blank_content(content.as_bytes()) {
            return Ok(None);
        }

        my_settings_reader::serde_yaml::from_str::<Self>(content)
            .map(Some)
            .map_err(|err| {
                format!(
                    "The secure settings are not settings YAML: {}",
                    super::reading_error(&err)
                )
            })
    }

    fn from_dynamic_yaml(file_name: &str, content: &[u8]) -> Result<Option<Self>, String> {
        if Self::is_blank_content(content) {
            return Ok(None);
        }

        Self::from_yaml(file_name, content).map(Some)
    }

    fn from_yaml(file_name: &str, content: &[u8]) -> Result<Self, String> {
        match my_settings_reader::serde_yaml::from_slice(content) {
            Ok(result) => Ok(result),
            Err(err) => Err(format!(
                "Invalid yaml format of file: {}. Err: {}",
                file_name,
                super::reading_error(&err)
            )),
        }
    }
}

/// A key which is there with nothing under it - `hosts:` - is read as if it were not there.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn resolve_file_name(file_name: Option<&str>) -> Result<String, String> {
    if let Some(file_name) = file_name {
        expand_home(file_name)
    } else {
        settings_file_path()
    }
}

async fn read_file_async(file_name: &str) -> Result<Vec<u8>, String> {
    tokio::fs::read(file_name)
        .await
        .map_err(|_| format!("Can not read settings from file: {}", file_name))
}

fn read_file(file_name: &str) -> Result<Vec<u8>, String> {
    std::fs::read(file_name).map_err(|_| format!("Can not read settings from file: {}", file_name))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    use super::SettingsModel;

    #[test]
    fn test() {
        let mut hosts = HashMap::new();

        hosts.insert(
            "localhost:9000".to_string(),
            HostSettings {
                additional_hosts: None,
                endpoint: EndpointSettings {
                    endpoint_type: "http1".to_owned(),
                    ssl_certificate: None,
                    client_certificate_ca: None,
                    modify_http_headers: None,
                    debug: None,
                    inject_country: None,
                    cloudflare: None,
                    load_balancer: None,
                    request_with_header_only: None,
                    allowed_origins: None,
                    google_auth: None,
                    oauth: None,
                    whitelisted_ip: None,
                    whitelisted_country: None,
                    template_id: None,
                    allowed_users: None,
                    api_keys_auth: None,
                    network_key: None,
                    keep_alive: None,
                    track_metrics_by_all_domains: None,
                    hsts: None,
                    mcp_buffer_size: None,
                    max_buffered_request_body: None,
                    max_request_body: None,
                    tls_min_version: None,
                    rate_limit: None,
                    rate_limit_burst: None,
                    timeouts: TimeoutsSettings::default(),
                },
                locations: vec![LocationSettings {
                    path: Some("/".to_owned()),
                    proxy_pass_to: "https://www.google.com".to_owned().into(),
                    location_type: Some("http".to_owned()),
                    modify_http_headers: None,
                    default_file: None,
                    status_code: None,
                    body: None,
                    content_type: None,
                    whitelisted_ip: None,
                    whitelisted_country: None,
                    domain_name: None,
                    compress: None,
                    trace_payload: None,
                    api_keys_auth: None,
                    auth_header: None,
                    allowed_hosts: None,
                    strip_path: None,
                    rate_limit: None,
                    rate_limit_burst: None,
                    network_key: None,
                    timeouts: TimeoutsSettings::default(),
                }],
            },
        );

        let mut ssh_configs = HashMap::new();

        ssh_configs.insert(
            "root@10.0.0.1".to_string(),
            SshConfigSettings {
                password: Some("my_password".into()),
                private_key_file: None,
                passphrase: None,
            },
        );

        ssh_configs.insert(
            "root@10.0.0.2".to_string(),
            SshConfigSettings {
                password: None,
                private_key_file: Some("~/certs/private_key.ssh".to_string()),
                passphrase: Some("my_pass_phrase".into()),
            },
        );

        let mut gateway_clients = HashMap::new();

        gateway_clients.insert(
            "client_id".to_string(),
            GatewayClientSettings {
                remote_host: "127.0.0.1:3000".to_string(),
                ssh_credentials: None,
                private_key: Some("london".to_string()),
                server_public_key: None,
                debug: None,
                compress: None,
                allow_incoming_forward_connections: None,
                connect_timeout: None,
                sync_ssl_certificates: None,
            },
        );

        let model = SettingsModel {
            hosts,
            global_settings: None,
            include: None,
            dynamic_configurations_file: None,
            real_time_configurations: None,
            dynamic_hosts: None,
            api_keys: None,
            variables: None,
            ssl_certificates: None,
            client_certificate_ca: None,
            ssh: Some(ssh_configs),
            g_auth: None,
            oauth: None,
            endpoint_templates: None,
            allowed_users: None,
            ip_white_lists: None,
            country_white_lists: None,
            gateway_server: None,
            gateway_clients: Some(gateway_clients),
        };

        let json = serde_yaml::to_string(&model).unwrap();

        println!("{}", json);
    }

    #[test]
    fn blank_dynamic_content_is_not_parsed() {
        for content in ["", " ", "\n", "\r\n", "  \n\t\r\n \n"] {
            let result = SettingsModel::from_dynamic_yaml("dynamic", content.as_bytes());
            assert!(result.unwrap().is_none(), "content: {:?}", content);
        }
    }

    #[test]
    fn non_blank_dynamic_content_is_parsed() {
        let result = SettingsModel::from_dynamic_yaml("dynamic", b"\n\nhosts: {}\n\n");
        assert!(result.unwrap().unwrap().hosts.is_empty());

        let result = SettingsModel::from_dynamic_yaml("dynamic", b"\n  not a settings file\n");
        assert!(result.is_err());
    }

    /// A guard with a typo in its name, or in a place where nobody looks for it, would be left out
    /// without a word.
    #[test]
    fn a_key_which_is_not_known_refuses_the_settings_wherever_it_is() {
        let host = |endpoint: &str, location: &str| {
            format!(
                "hosts:\n  localhost:8000:\n    endpoint:\n      type: http\n      read_timeout: 1000\n{endpoint}    locations:\n    - path: /\n      read_timeout: 1000\n{location}"
            )
        };

        SettingsModel::from_yaml("settings", host("", "").as_bytes()).unwrap();

        for (content, key) in [
            (host("      whitelisted_ips: office\n", ""), "whitelisted_ips"),
            (host("", "      api_key_auth: clients\n"), "api_key_auth"),
            (host("    template_id: a\n", ""), "template_id"),
            (
                host(
                    "",
                    "      modify_http_headers:\n        remove:\n          requests: [x-one]\n",
                ),
                "requests",
            ),
            (
                "ip_whitelists:\n  office: [10.0.0.1]\n".to_string(),
                "ip_whitelists",
            ),
            (
                "global_settings:\n  max_connection: 5\n".to_string(),
                "max_connection",
            ),
            (
                "global_settings:\n  connection_settings:\n    session_keys: a\n".to_string(),
                "session_keys",
            ),
            (
                "endpoint_templates:\n  office:\n    allowed_users: admins\n".to_string(),
                "allowed_users",
            ),
            (
                "g_auth:\n  google:\n    client_id: a\n    client_secret: b\n    whitelisted_domains: c\n    whitelisted_users: d\n"
                    .to_string(),
                "whitelisted_users",
            ),
            (
                "oauth:\n  claude:\n    client_id: a\n    client_secret: b\n    consent_password: c\n    redirect_uris: d\n"
                    .to_string(),
                "redirect_uris",
            ),
            (
                "ssh:\n  root@10.0.0.1:\n    private_key: a\n".to_string(),
                "private_key",
            ),
            (
                "ssl_certificates:\n- id: a\n  key: b\n".to_string(),
                "key",
            ),
            (
                "client_certificate_ca:\n- id: a\n  crl: b\n".to_string(),
                "crl",
            ),
            (
                "gateway_server:\n  port: 30000\n  allowed_ips: [10.0.0.1]\n".to_string(),
                "allowed_ips",
            ),
            (
                "gateway_clients:\n  b:\n    remote_host: 10.0.0.1:30000\n    allow_forward: true\n"
                    .to_string(),
                "allow_forward",
            ),
        ] {
            let err = SettingsModel::from_yaml("settings", content.as_bytes()).unwrap_err();
            assert!(
                err.contains(&format!("unknown field `{key}`")),
                "{content}: {err}"
            );

            // One of the first level is told without a line: it is of the whole file.
            assert!(
                err.contains(" at line ") || content.starts_with(key),
                "{content}: {err}"
            );
        }
    }

    /// The hosts may all be in the included files: a file without them - or with `hosts:` and
    /// nothing under it - is read, and has no hosts.
    #[test]
    fn hosts_are_not_required() {
        for content in [
            "include:\n- ~/hosts.yaml\n",
            "hosts:\ninclude:\n- ~/hosts.yaml\n",
            "hosts: {}\n",
            "variables:\n  ENV: dev\n",
        ] {
            let model = SettingsModel::from_yaml("settings", content.as_bytes())
                .unwrap_or_else(|err| panic!("{content:?}: {err}"));
            assert!(model.hosts.is_empty(), "{content:?}");
        }

        let model = SettingsModel::from_yaml(
            "settings",
            b"include:\n- ~/hosts.yaml\nhosts:\n  localhost:8000:\n    endpoint:\n      type: http\n    locations:\n    - proxy_pass_to: http://127.0.0.1:9000\n",
        )
        .unwrap();
        assert_eq!(model.hosts.len(), 1);
        assert_eq!(model.include.unwrap(), vec!["~/hosts.yaml".to_string()]);

        // Hosts which are not a map are still an error.
        assert!(SettingsModel::from_yaml("settings", b"hosts: 5\n").is_err());
    }

    #[test]
    fn blank_dynamic_file_is_loaded_as_no_data() {
        let file_name = std::env::temp_dir().join(format!(
            "my-reverse-proxy-blank-dynamic-{}.yaml",
            std::process::id()
        ));
        std::fs::write(&file_name, " \n\n  \r\n").unwrap();

        let result = SettingsModel::load_dynamic(file_name.to_str().unwrap());

        std::fs::remove_file(&file_name).unwrap();
        assert!(result.unwrap().is_none());
    }
}
