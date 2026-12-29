use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};

use crate::{
    configurations::GoogleAuthCredentials,
    error_templates::html_escape,
    h1_utils::Http1ResponseBuilder,
    types::{Email, HttpRequestReader},
};

/// A page the proxy answers with itself on an endpoint with `google_auth`. It is the same page on
/// both paths of the proxy.
///
/// It comes in place of whatever was asked for - a script, a picture - and is not to be kept by
/// anybody as that: `Cache-Control: no-store`.
pub struct SignInPage {
    status: u16,
    html: String,
    set_cookie: Option<String>,
}

impl SignInPage {
    /// The page of somebody who is not signed in.
    pub fn sign_in(req: &impl HttpRequestReader, credentials: &GoogleAuthCredentials) -> Self {
        let url = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?scope=openid%20email&access_type=offline&include_granted_scopes=true&response_type=code&state=state_parameter_passthrough_value&redirect_uri={}&client_id={}",
            url_utils::url_encoder::encode_string(&super::redirect_url(req)),
            url_utils::url_encoder::encode_string(&credentials.client_id),
        );

        Self::new(200, link(&url, "Sign in with Google"))
    }

    pub fn signed_in(req: &impl HttpRequestReader, email: &Email) -> Self {
        Self::new(
            200,
            format!(
                "<h2>Authenticated user: {}</h2>{}",
                html_escape(email.as_str()),
                link(&super::root_url(req), "Ok")
            ),
        )
    }

    /// `for_other_sites`: as the cookie of the sign-in was made with - see
    /// [`super::sign_in_cookie`].
    pub fn signed_out(req: &impl HttpRequestReader, for_other_sites: bool) -> Self {
        Self::ending_the_sign_in(
            200,
            req,
            "You have successfully logged out!",
            for_other_sites,
        )
    }

    /// Google knows the user, and the email is of a domain which is not let in.
    pub fn domain_not_allowed(req: &impl HttpRequestReader, for_other_sites: bool) -> Self {
        Self::ending_the_sign_in(403, req, "Unauthorized email domain", for_other_sites)
    }

    /// A sign-in which came to nothing, and why.
    pub fn failed(req: &impl HttpRequestReader, reason: &str) -> Self {
        Self::new(
            400,
            format!(
                "<h2>Sign in with Google failed</h2><p>{}</p>{}",
                html_escape(reason),
                link(&super::root_url(req), "Try again")
            ),
        )
    }

    /// The cookies the application keeps for its scripts go by a script. The one of the sign-in no
    /// script sees: it goes by the answer.
    fn ending_the_sign_in(
        status: u16,
        req: &impl HttpRequestReader,
        text: &str,
        for_other_sites: bool,
    ) -> Self {
        let content = format!(
            r###"<h2>{text}</h2>{}
            <script>
            var cookies = document.cookie.split(";");

            for (let i = 0; i < cookies.length; i++) {{
                var cookie = cookies[i];
                var eqPos = cookie.indexOf("=");
                var name = eqPos > -1 ? cookie.substr(0, eqPos) : cookie;
                document.cookie = name + "=;expires=Thu, 01 Jan 1970 00:00:00 GMT";
            }}
            </script>
            "###,
            link(&super::root_url(req), "Ok")
        );

        Self::new(status, content).with_cookie(super::signed_out_cookie(for_other_sites))
    }

    /// `content`: html already.
    fn new(status: u16, content: String) -> Self {
        Self {
            status,
            html: in_template(&content),
            set_cookie: None,
        }
    }

    pub fn with_cookie(mut self, set_cookie: String) -> Self {
        self.set_cookie = Some(set_cookie);
        self
    }

    /// The page as an HTTP/1.1 response.
    pub fn h1_response(&self) -> Vec<u8> {
        self.headers()
            .fold(
                Http1ResponseBuilder::new(self.status),
                |builder, (name, value)| builder.add_header(name, value),
            )
            .build_with_body(self.html.as_bytes())
    }

    /// The page as a response of the hyper path.
    pub fn hyper_response(self) -> hyper::Response<BoxBody<Bytes, String>> {
        self.headers()
            .fold(
                hyper::Response::builder().status(self.status),
                |builder, (name, value)| builder.header(name, value),
            )
            .body(
                Full::new(Bytes::from(self.html))
                    .map_err(crate::to_hyper_error)
                    .boxed(),
            )
            .expect("a status code and valid headers")
    }

    fn headers(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
        ]
        .into_iter()
        .chain(
            self.set_cookie
                .as_deref()
                .map(|value| ("set-cookie", value)),
        )
    }
}

fn link(url: &str, text: &str) -> String {
    format!(
        r#"<a class="btn btn-primary" href="{}">{text}</a>"#,
        html_escape(url)
    )
}

fn in_template(content: &str) -> String {
    format!(
        r###"<html><head><title>Authentication</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
        <style>
        #main {{
            --total-width: 100vw;
            --total-height: 100vh;
            text-align: center;
            width: 100%;
            height: 100vh;
        }}
        </style>
        </head><body>
        <table id="main">
        <tr>
        <td>
        {content}
        </td>
        </tr>
        </table>
        </body>
        </html>"###,
    )
}
