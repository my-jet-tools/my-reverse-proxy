use serde::Serialize;

use crate::secure::StoredGoogleAuth;

/// A way to sign in with Google as the API tells of it: everything `set` was given but the secret.
#[derive(Serialize)]
pub struct GoogleAuthHttpModel {
    pub id: String,
    pub client_id: String,
    pub emails: Vec<String>,
    pub domains: Vec<String>,
    /// Minutes.
    pub same_ip_session_expiration: u32,
    /// Minutes.
    pub other_ip_session_expiration: u32,
    pub whitelist: Vec<WhitelistedPersonHttpModel>,
    /// The id of the ip list whose users are let in from their addresses. `null` - none.
    pub ip_white_list: Option<String>,
}

#[derive(Serialize)]
pub struct WhitelistedPersonHttpModel {
    pub email: String,
    pub ip: String,
}

impl GoogleAuthHttpModel {
    pub fn new(google_auth: StoredGoogleAuth) -> Self {
        Self {
            id: google_auth.id,
            client_id: google_auth.client_id,
            emails: google_auth.emails,
            domains: google_auth.domains,
            same_ip_session_expiration: google_auth.same_ip_session_expiration,
            other_ip_session_expiration: google_auth.other_ip_session_expiration,
            whitelist: google_auth
                .whitelist
                .into_iter()
                .map(|itm| WhitelistedPersonHttpModel {
                    email: itm.email,
                    ip: itm.ip,
                })
                .collect(),
            ip_white_list: google_auth.ip_white_list,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_not_told() {
        let model = GoogleAuthHttpModel::new(StoredGoogleAuth {
            id: "jetdev".to_string(),
            client_id: "1-a.apps.googleusercontent.com".to_string(),
            client_secret: "GOCSPX-secret".to_string(),
            emails: vec!["ivan@example.com".to_string()],
            domains: Vec::new(),
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![crate::secure::StoredWhitelistedPerson {
                email: "ivan@example.com".to_string(),
                ip: "203.0.113.5".to_string(),
            }],
            ip_white_list: Some("ip_whitelister".to_string()),
        });

        assert_eq!(
            serde_json::to_value(&model).unwrap(),
            serde_json::json!({
                "id": "jetdev",
                "client_id": "1-a.apps.googleusercontent.com",
                "emails": ["ivan@example.com"],
                "domains": [],
                "same_ip_session_expiration": 10080,
                "other_ip_session_expiration": 1440,
                "whitelist": [{"email": "ivan@example.com", "ip": "203.0.113.5"}],
                "ip_white_list": "ip_whitelister",
            })
        );
    }
}
