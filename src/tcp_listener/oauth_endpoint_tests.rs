//! What an endpoint with an `oauth:` block answers itself, on an `http` endpoint (the h1 pipeline)
//! and on an `http2` one (hyper).

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::ambiguous_path_tests::{start_endpoint_of, H1Client, H2Client};
use crate::{
    configurations::ListenHttpEndpointType, oauth::percent_encode, settings::OAuthSettings,
    settings_compiled::SettingsCompiled,
};

const METADATA: &str = "/.well-known/oauth-authorization-server";

/// An endpoint with an `oauth:` block of its own. `endpoint`: more lines of its `endpoint:`.
pub(super) async fn start_endpoint(
    endpoint_type: ListenHttpEndpointType,
    oauth_id: &str,
    endpoint: &str,
) -> u16 {
    let mut settings = SettingsCompiled::default();
    settings.oauth.insert(
        oauth_id.to_string(),
        OAuthSettings {
            client_id: "claude".to_string(),
            client_secret: "a-secret-of-the-test".into(),
            consent_password: "a-password-of-the-test".into(),
            public_url: None,
            signing_key: Some("a-signing-key-of-the-test-32-bytes-long".into()),
            signing_key_file: None,
            access_token_ttl_sec: None,
            refresh_token_ttl_sec: None,
        },
    );

    start_endpoint_of(
        &settings,
        endpoint_type,
        &format!("  oauth: {oauth_id}\n{endpoint}"),
        "- path: /\n  type: http\n  proxy_pass_to: http://127.0.0.1:9\n",
    )
    .await
}

/// The proxy answers the pages of its oauth server before a location is picked, and they are held
/// to `rate_limit` of the endpoint as everything else of it: a password is guessed there.
#[tokio::test]
async fn the_oauth_pages_are_held_to_the_rate_limit_of_the_endpoint() {
    let limit = "  rate_limit: 2/h\n";
    let expected = [200, 200, 429];

    let port = start_endpoint(ListenHttpEndpointType::Http1, "limited_h1", limit).await;
    for status in expected {
        let response = H1Client::connect(port).await.get(METADATA, None).await;
        assert_eq!(response.status, status);
    }

    let port = start_endpoint(ListenHttpEndpointType::Http2, "limited_h2", limit).await;
    for status in expected {
        let response = H2Client::connect(port).await.get(METADATA, None).await;
        assert_eq!(response.status, status);
    }
}

/// The answer to a `HEAD` is a head alone: a body after it would be read by the client as the start
/// of the next answer on the connection.
#[tokio::test]
async fn the_answer_to_a_head_has_no_body() {
    let port = start_endpoint(ListenHttpEndpointType::Http1, "head_h1", "").await;

    // A page of the oauth server, and the challenge to a request with no token.
    for target in [METADATA, "/mcp"] {
        let mut client = H1Client::connect(port).await;

        let request = format!("HEAD {target} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        client.stream.write_all(request.as_bytes()).await.unwrap();

        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.stream.read_u8().await.unwrap());
        }

        let next = client.get(METADATA, None).await;
        assert_eq!(next.status, 200, "after HEAD {target}");
    }
}

/// A path or an `Authorization` with a letter of several bytes, where the well-known path and
/// `Bearer ` end inside it, is answered as any other - and the connection goes on.
#[tokio::test]
async fn letters_of_several_bytes_are_answered_as_any_others() {
    let target = METADATA.replace("server", "serve\u{e9}");

    let port = start_endpoint(ListenHttpEndpointType::Http1, "letters_h1", "").await;
    let mut client = H1Client::connect(port).await;

    for (target, headers) in [
        (target.as_str(), ""),
        ("/mcp", "Authorization: Bearer\u{e9}token\r\n"),
    ] {
        let response = client.request("GET", target, headers, b"").await;
        assert_eq!(response.status, 401, "{target}");
    }

    let port = start_endpoint(ListenHttpEndpointType::Http2, "letters_h2", "").await;
    let mut client = H2Client::connect(port).await;

    for target in [target.as_str(), "/mcp"] {
        assert_eq!(client.get(target, None).await.status, 401, "{target}");
    }
}

/// A client may send its form in pieces, with the length of each in front of it: these are no part
/// of the form. And the connection goes on behind it.
#[tokio::test]
async fn a_form_sent_in_chunks_is_read_as_any_other() {
    let port = start_endpoint(ListenHttpEndpointType::Http1, "chunked_h1", "").await;
    let mut client = H1Client::connect(port).await;

    let form = "grant_type=refresh_token&refresh_token=unknown&client_id=claude&client_secret=a-secret-of-the-test";
    let (first, second) = form.split_at(17);
    let chunks = format!(
        "{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
        first.len(),
        second.len()
    );

    let content_length = format!("Content-Length: {}\r\n", form.len());

    for (framing, body) in [
        (content_length.as_str(), form),
        ("Transfer-Encoding: chunked\r\n", chunks.as_str()),
    ] {
        let headers = format!("Content-Type: application/x-www-form-urlencoded\r\n{framing}");
        let response = client
            .request("POST", "/oauth/token", &headers, body.as_bytes())
            .await;

        // The client is who it says, and the token is of nobody.
        let answer: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(answer["error"], "invalid_grant", "{framing}");
        assert_eq!(response.status, 400, "{framing}");
    }
}

/// A form of an oauth page is a few hundred bytes. One which is too large, or does not come to its
/// end, is not waited for.
#[tokio::test]
async fn a_form_which_is_too_large_or_does_not_come_is_not_waited_for() {
    let endpoint = "  read_timeout: 300\n";
    let port = start_endpoint(ListenHttpEndpointType::Http1, "large_h1", endpoint).await;

    let mut client = H1Client::connect(port).await;
    let headers = "Content-Length: 1000000\r\n";
    let response = client
        .request("POST", "/oauth/token", headers, &[b'a'; 65 * 1024])
        .await;
    assert_eq!(response.status, 413);

    // A byte now and then, each of them within the timeout of a read.
    let mut client = H1Client::connect(port).await;
    let head = format!("POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\n{headers}\r\n");
    client.stream.write_all(head.as_bytes()).await.unwrap();

    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while client.stream.write_all(b"a").await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });
    closed.await.expect("the form is waited for with no end");
}

/// One `oauth:` block may stand on several endpoints. A client which does not say which resource it
/// wants gets a token for the endpoint it was authorized at, and for no other one.
#[tokio::test]
async fn a_token_opens_the_endpoint_it_was_issued_at_and_no_other_of_the_block() {
    let block = "shared_block";
    let its_own = start_endpoint(ListenHttpEndpointType::Http1, block, "").await;
    let other = start_endpoint(ListenHttpEndpointType::Http1, block, "").await;

    let token = get_access_token(its_own).await;

    // Nobody listens where the location leads: past the gate it is a 503.
    assert_eq!(status_with_token(its_own, &token).await, 503);
    assert_eq!(status_with_token(other, &token).await, 401);

    // And the other one gives a token of its own.
    let token = get_access_token(other).await;
    assert_eq!(status_with_token(other, &token).await, 503);
    assert_eq!(status_with_token(its_own, &token).await, 401);
}

async fn status_with_token(port: u16, token: &str) -> u16 {
    H1Client::connect(port)
        .await
        .request(
            "GET",
            "/mcp",
            &format!("Authorization: Bearer {token}\r\n"),
            b"",
        )
        .await
        .status
}

/// What a client does: the consent, and the exchange of its code. It names no `resource`.
async fn get_access_token(port: u16) -> String {
    let redirect_uri = percent_encode("http://127.0.0.1:9000/callback");

    let consent = post_form(
        port,
        "/oauth/authorize",
        &format!(
            "response_type=code&client_id=claude&redirect_uri={redirect_uri}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&consent_password=a-password-of-the-test"
        ),
    )
    .await;

    let (_, code) = consent
        .split_once("code=")
        .unwrap_or_else(|| panic!("no code in {consent}"));
    let code = code.split(['&', '\r']).next().unwrap();

    let tokens = post_form(
        port,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={redirect_uri}&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&client_id=claude&client_secret=a-secret-of-the-test"
        ),
    )
    .await;

    let (_, body) = tokens.split_once("\r\n\r\n").unwrap();
    let body: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|_| panic!("no tokens in {tokens}"));

    body["access_token"].as_str().unwrap().to_string()
}

/// The whole answer, with its head.
async fn post_form(port: u16, target: &str, form: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();

    response
}
