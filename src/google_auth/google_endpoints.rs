use std::time::Duration;

/// How long each of the requests to Google may take, with its answer read.
pub const GOOGLE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a sign-in goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleEndpoints {
    /// Where the browser is sent to sign in.
    pub authorize_url: String,
    /// Gives an access token for the code the browser comes back with.
    pub token_url: String,
    /// Tells whose the access token is.
    pub user_info_url: String,
}

impl GoogleEndpoints {
    fn google() -> Self {
        Self {
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_url: "https://oauth2.googleapis.com/token".to_string(),
            user_info_url: "https://www.googleapis.com/oauth2/v1/userinfo".to_string(),
        }
    }

    /// Google's own. A test has a Google of its own for the `client_id` it made up.
    pub fn of_client(client_id: &str) -> Self {
        #[cfg(test)]
        if let Some(endpoints) = fakes::find(client_id) {
            return endpoints;
        }

        let _ = client_id;
        Self::google()
    }
}

/// Where the browser goes to sign in with Google. It comes back to `redirect_uri`, with `state` as
/// it is here. `another_account`: Google asks which account it is, even when there is one.
pub fn google_sign_in_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    another_account: bool,
) -> String {
    use crate::oauth::percent_encode;

    let mut url = format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email&state={}",
        GoogleEndpoints::of_client(client_id).authorize_url,
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(state),
    );

    if another_account {
        url.push_str("&prompt=select_account");
    }

    url
}

#[cfg(test)]
pub mod fakes {
    use std::{collections::HashMap, sync::Mutex};

    use super::GoogleEndpoints;

    static FAKES: Mutex<Option<HashMap<String, GoogleEndpoints>>> = Mutex::new(None);

    /// From now on the sign-ins of `client_id` go to `endpoints`. A test has a client id of its
    /// own: the ones which run at the same time do not see each other's.
    pub fn register(client_id: &str, endpoints: GoogleEndpoints) {
        FAKES
            .lock()
            .unwrap()
            .get_or_insert_default()
            .insert(client_id.to_string(), endpoints);
    }

    pub(super) fn find(client_id: &str) -> Option<GoogleEndpoints> {
        FAKES.lock().unwrap().as_ref()?.get(client_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_goes_to_google_and_is_told_where_to_come_back() {
        let client_id = "1-a.apps.googleusercontent.com";
        let back = "https://mcp.example.com/authorized";

        assert_eq!(
            google_sign_in_url(client_id, back, "st&te", false),
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=1-a.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fmcp.example.com%2Fauthorized&response_type=code&scope=openid%20email&state=st%26te"
        );
        assert!(google_sign_in_url(client_id, back, "state", true)
            .ends_with("&state=state&prompt=select_account"));
    }
}
