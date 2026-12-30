//! An endpoint people sign in to with Google, with no network but the one to the Google of the
//! tests: its requests are made here, at whatever time and from whatever address.

use std::sync::Arc;

use super::{answer_own_path::answer, GoogleSessions, OwnPath, OwnPathContext, OwnRequest};
use crate::{
    configurations::{
        EndpointGoogleAuth, EndpointHttpHostString, HttpEndpointInfo, ListenHttpEndpointType,
    },
    google_auth::test_google::FakeGoogle,
    oauth::{OAuthHttpResponse, OAuthMethod},
    secure::{GoogleAuth, StoredGoogleAuth, StoredWhitelistedPerson},
    settings_compiled::SettingsCompiled,
};

pub const NOW: i64 = 1_800_000_000;
pub const DAY: i64 = 24 * 60 * 60;

pub const BASE_URL: &str = "https://mcp.example.com";

/// Where ivan signs in from.
pub const HOME: &str = "203.0.113.5";
pub const ELSEWHERE: &str = "198.51.100.7";
/// Whoever comes from here is petr.
pub const OFFICE: &str = "192.0.2.1";

/// There are the MCP servers `/jetdev` and `/other`, and a web application at `/`.
pub struct TestSite {
    pub endpoint: HttpEndpointInfo,
    pub sessions: Arc<GoogleSessions>,
    pub google_auth: GoogleAuth,
    pub google: FakeGoogle,
}

/// A request of a browser or a client.
#[derive(Clone, Copy)]
pub struct Sent<'s> {
    pub path_and_query: &'s str,
    /// `Some`: it is a `POST` of this form.
    pub form: Option<&'s str>,
    /// `Cookie`.
    pub cookies: &'s str,
    pub ip: &'s str,
    pub now: i64,
}

impl<'s> Sent<'s> {
    /// A `GET` of a browser with no cookies, at home.
    pub fn get(path_and_query: &'s str) -> Self {
        Self {
            path_and_query,
            form: None,
            cookies: "",
            ip: HOME,
            now: NOW,
        }
    }

    pub fn post(path: &'s str, form: &'s str) -> Self {
        Self {
            form: Some(form),
            ..Self::get(path)
        }
    }
}

impl TestSite {
    pub async fn new() -> Self {
        let client_id = format!(
            "{}.apps.googleusercontent.com",
            uuid::Uuid::new_v4().simple()
        );

        let google_auth = GoogleAuth::of_stored(&StoredGoogleAuth {
            id: "office".to_string(),
            client_id: client_id.clone(),
            client_secret: "secret".to_string(),
            emails: vec!["ivan@example.com".to_string()],
            domains: Vec::new(),
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![StoredWhitelistedPerson {
                email: "petr@example.com".to_string(),
                ip: OFFICE.to_string(),
            }],
            ip_white_list: None,
        })
        .unwrap();

        Self {
            endpoint: endpoint().await,
            sessions: Arc::new(GoogleSessions::new()),
            google_auth,
            google: FakeGoogle::start(&client_id).await,
        }
    }

    /// What one of the own paths answers.
    pub async fn send(&self, sent: Sent<'_>) -> OAuthHttpResponse {
        let (path, query) = match sent.path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (sent.path_and_query, None),
        };

        let cookie = |name: &str| {
            crate::utils::get_cookie(sent.cookies, name).map(|value| value.to_string())
        };

        let request = OwnRequest {
            path: OwnPath::of(path).unwrap_or_else(|| panic!("{path} is not an own path")),
            method: if sent.form.is_some() {
                OAuthMethod::Post
            } else {
                OAuthMethod::Get
            },
            query: query.map(str::to_string),
            base_url: BASE_URL.to_string(),
            content_type: None,
            session_cookie: cookie(super::SESSION_COOKIE_NAME),
            sign_in_cookie: cookie(super::SIGN_IN_COOKIE_NAME),
            ip: sent.ip.parse().ok(),
            body: sent.form.unwrap_or_default().as_bytes().to_vec(),
        };

        answer(&OwnPathContext {
            sessions: &self.sessions,
            google_auth: &self.google_auth,
            endpoint: &self.endpoint,
            request: &request,
            now: sent.now,
        })
        .await
    }

    /// Signs `email` in by a browser: `sent` is the request it is not let in with - it is sent to
    /// Google by. Returns its cookies and where it got back to.
    pub async fn sign_in(&self, sent: Sent<'_>, email: &str) -> SignedIn {
        let to_google = self.send(sent).await;
        assert_eq!(to_google.status_code, 302);

        let nonce = cookie_of(&to_google);
        let state = parameter_of(location_of(&to_google), "state");

        self.google.knows_code("the-code", email, true);

        let back = self
            .send(Sent {
                path_and_query: &format!("/authorized?code=the-code&state={state}"),
                form: None,
                cookies: &format!("{nonce}; {}", sent.cookies),
                ..sent
            })
            .await;

        assert_eq!(back.status_code, 302, "{}", text_of(&back));

        SignedIn {
            cookies: cookie_of(&back),
            location: location_of(&back).to_string(),
        }
    }
}

pub struct SignedIn {
    pub cookies: String,
    pub location: String,
}

pub async fn endpoint() -> HttpEndpointInfo {
    let host_settings = serde_yaml::from_str(
        "endpoint:\n  type: http\nlocations:\n- path: /jetdev\n  type: mcp\n  proxy_pass_to: http://127.0.0.1:9000/jetdev\n- path: /other\n  type: mcp\n  proxy_pass_to: http://127.0.0.1:9001/other\n- path: /\n  proxy_pass_to: http://127.0.0.1:9002\n",
    )
    .unwrap();

    let mut endpoint = crate::scripts::compile_http_configuration(
        &SettingsCompiled::default(),
        EndpointHttpHostString::new("mcp.example.com:443".to_string()).unwrap(),
        &host_settings,
        ListenHttpEndpointType::Http1,
    )
    .await
    .unwrap();

    // It would need a certificate to be compiled as one.
    endpoint.listen_endpoint_type = ListenHttpEndpointType::Https1;
    endpoint.g_auth = Some(EndpointGoogleAuth::OfSecureStore("office".to_string()));
    endpoint
}

pub fn header_of<'s>(response: &'s OAuthHttpResponse, name: &str) -> Option<&'s str> {
    response
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

pub fn location_of(response: &OAuthHttpResponse) -> &str {
    header_of(response, "location").unwrap_or_else(|| panic!("{}", text_of(response)))
}

/// `name=value` of the cookie the response sets.
pub fn cookie_of(response: &OAuthHttpResponse) -> String {
    header_of(response, "set-cookie")
        .unwrap_or_else(|| panic!("{}", text_of(response)))
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

pub fn text_of(response: &OAuthHttpResponse) -> String {
    String::from_utf8(response.body.clone()).unwrap()
}

pub fn json_of(response: &OAuthHttpResponse) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap()
}

/// The parameter `name` of the query string of `url`, decoded.
pub fn parameter_of(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap_or_else(|| panic!("{url}"));

    crate::oauth::parse_form_urlencoded(query)
        .remove(name)
        .unwrap_or_else(|| panic!("there is no {name} in {url}"))
}

/// What the form on `page` sends when the button with `answer` is pressed.
pub fn form_of(page: &OAuthHttpResponse, answer: &str) -> String {
    let html = text_of(page);
    let unescape = |text: &str| {
        text.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#x27;", "'")
            .replace("&amp;", "&")
    };

    let mut fields: Vec<String> = html
        .split(r#"<input type="hidden" name=""#)
        .skip(1)
        .map(|field| {
            let (name, rest) = field.split_once(r#"" value=""#).unwrap();
            let (value, _) = rest.split_once('"').unwrap();
            format!("{name}={}", crate::oauth::percent_encode(&unescape(value)))
        })
        .collect();

    assert!(!fields.is_empty(), "there is no form on {html}");

    fields.push(format!("answer={answer}"));
    fields.join("&")
}
