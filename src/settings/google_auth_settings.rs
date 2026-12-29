use serde::*;
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct GoogleAuthSettings {
    pub client_id: String,
    pub client_secret: crate::types::ProtectedString,
    pub whitelisted_domains: String,
}
