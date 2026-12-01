use serde::*;

use super::*;

pub enum LocationType {
    Http,
    Http2,
    Https1,
    Https2,
    Files,
    StaticContent,
    UnixSocketHttp,
    UnixSocketHttp2,
    Mcp,
    McpH2,
    Drop,
    DynamicProxy,
}

impl LocationType {
    pub fn detect_from_location_settings(
        location_settings: &LocationSettings,
    ) -> Result<Self, String> {
        match location_settings.proxy_pass_to.as_ref() {
            Some(src) => {
                if src.eq_ignore_ascii_case("static") {
                    return Ok(Self::StaticContent);
                }

                if src.eq_ignore_ascii_case("drop") {
                    return Ok(Self::Drop);
                }

                if src.eq_ignore_ascii_case(crate::consts::location_type::DYNAMIC)
                    || src.eq_ignore_ascii_case("dynamic_proxy")
                {
                    return Ok(Self::DynamicProxy);
                }

                let mut splitted = src.split("->");

                let mut left_part = splitted.next().unwrap();

                if let Some(right_part) = splitted.next() {
                    left_part = right_part;
                }

                if left_part.starts_with("unix+http2") {
                    return Ok(Self::UnixSocketHttp2);
                };

                if left_part.starts_with("unix+http") {
                    return Ok(Self::UnixSocketHttp);
                };

                if left_part.starts_with("https") {
                    return Ok(Self::Https1);
                };

                if left_part.starts_with("http") {
                    return Ok(Self::Http);
                };

                Ok(Self::Files)
            }
            None => Ok(Self::StaticContent),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LocationSettings {
    pub path: Option<String>,
    pub proxy_pass_to: Option<String>,
    #[serde(rename = "type")]
    pub location_type: Option<String>,
    pub domain_name: Option<String>,
    pub modify_http_headers: Option<ModifyHttpHeadersSettings>,
    pub default_file: Option<String>,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub body: Option<String>,
    pub whitelisted_ip: Option<String>,
    /// The id of a list of `country_white_lists`: this location serves a client only from a
    /// country of it - on top of what the endpoint asks.
    pub whitelisted_country: Option<String>,
    pub compress: Option<bool>,
    pub trace_payload: Option<bool>,
    /// The id of a set of `api_keys:` this location takes requests with a key of in `X-Api-Key`
    /// only - in place of the one of its endpoint. `none` opens the location although its
    /// endpoint is guarded. See [`crate::api_keys`].
    pub api_keys_auth: Option<String>,
    /// Removed: `api_keys_auth` took its place. Read only to refuse the settings - a location
    /// with it left in would be open to everybody without a word.
    pub auth_header: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    pub strip_path: Option<bool>,
    /// The requests one client may make to the location - `10/s`, `600/m`, `100/h` - on top of
    /// the `rate_limit` of its endpoint. Over it: `429`. See [`crate::types::RateLimiter`].
    pub rate_limit: Option<String>,
    /// The requests of `rate_limit` a client may make at once. Absent: the number of the rate.
    pub rate_limit_burst: Option<u32>,
    /// The network keys of the pool, by their ids, this location decrypts the request bodies it
    /// passes on with (`Content-Encoding: aes128gcm`, what FlUrl's `encrypted(&key)` sends), and
    /// encrypts the answers to them with: one id, or several while a key is rotated. Absent: the
    /// one of the endpoint; `none`: no key, whatever the endpoint says. See
    /// [`crate::encrypted_location`].
    pub network_key: Option<NetworkKeySettings>,
    #[serde(flatten)]
    pub timeouts: TimeoutsSettings,
}

impl LocationSettings {
    pub fn get_location_type(&self) -> Result<Option<LocationType>, String> {
        use crate::consts::location_type::*;
        if let Some(location_type) = self.location_type.as_ref() {
            match location_type.as_str() {
                "unix+http" => Ok(LocationType::UnixSocketHttp.into()),
                "unix+http2" => Ok(LocationType::UnixSocketHttp2.into()),
                "http" => Ok(LocationType::Http.into()),
                "http2" => Ok(LocationType::Http2.into()),
                "https" => Ok(LocationType::Https1.into()),
                "https1" => Ok(LocationType::Https1.into()),
                "https2" => Ok(LocationType::Https2.into()),
                STATIC => Ok(LocationType::StaticContent.into()),
                MCP => Ok(LocationType::Mcp.into()),
                MCP_H2 => Ok(LocationType::McpH2.into()),
                "drop" => Ok(LocationType::Drop.into()),
                DYNAMIC | "dynamic_proxy" => Ok(LocationType::DynamicProxy.into()),
                _ => Err(format!("Unknown remote location type {}", location_type)),
            }
        } else {
            Ok(None)
        }
    }

    pub fn get_compress(&self) -> bool {
        self.compress.unwrap_or(false)
    }

    pub fn get_strip_path(&self) -> bool {
        self.strip_path.unwrap_or(false)
    }

    /// What `network_key` of the location says: nothing - the one of its endpoint goes; `none` -
    /// bodies go on as they come; or the ids of its own keys.
    pub fn get_network_key_choice(&self) -> Result<NetworkKeyChoice, String> {
        match self.network_key.as_ref() {
            None => Ok(NetworkKeyChoice::OfTheEndpoint),
            Some(network_key) => match network_key.ids()? {
                Some(ids) => Ok(NetworkKeyChoice::Own(ids)),
                None => Ok(NetworkKeyChoice::Off),
            },
        }
    }
}

/// What `network_key` of a location says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkKeyChoice {
    /// Nothing: the `network_key` of the endpoint - or of its template - goes.
    OfTheEndpoint,
    /// `none`: the location passes bodies on as they come, whatever its endpoint says.
    Off,
    /// The ids of the keys of the pool the location takes, in their order, each once.
    Own(Vec<String>),
}

/// `network_key:` of a location or of an endpoint takes one id, a list of them, or `none`.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum NetworkKeySettings {
    Single(String),
    List(Vec<String>),
}

impl NetworkKeySettings {
    /// The ids, in their order, each once - checked as ids of the pool. `None`: `none`, no key at
    /// all.
    pub fn ids(&self) -> Result<Option<Vec<String>>, String> {
        let ids: &[String] = match self {
            Self::Single(id) if crate::secure::is_no_network_key(id) => return Ok(None),
            Self::Single(id) => std::slice::from_ref(id),
            Self::List(ids) => ids.as_slice(),
        };

        if ids.is_empty() {
            return Err(format!(
                "network_key is an empty list: name the id of a network key, '{}', or leave it out",
                crate::secure::NO_NETWORK_KEY
            ));
        }

        let mut result: Vec<String> = Vec::with_capacity(ids.len());

        for id in ids {
            if crate::secure::is_no_network_key(id) {
                return Err(format!(
                    "network_key: '{}' stands alone - it is no key, and a list of keys does not take it",
                    crate::secure::NO_NETWORK_KEY
                ));
            }

            let id = crate::secure::check_network_key_id(id)
                .map_err(|err| format!("network_key: {err}"))?;

            if !result.iter().any(|known| known == id) {
                result.push(id.to_string());
            }
        }

        Ok(Some(result))
    }

    /// The same ids, each with `apply` - the variables of the settings - applied to it.
    pub fn map_ids(
        self,
        mut apply: impl FnMut(String) -> Result<String, String>,
    ) -> Result<Self, String> {
        match self {
            Self::Single(id) => Ok(Self::Single(apply(id)?)),
            Self::List(ids) => Ok(Self::List(
                ids.into_iter().map(apply).collect::<Result<_, _>>()?,
            )),
        }
    }
}
