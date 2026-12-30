//! The control port end to end: the server `main()` starts, on a free port. The folder of the UI
//! is `./wwwroot` of the directory the process runs in - under `cargo test` that is the root of
//! the crate, so `/../Cargo.toml` names a file which is there and is not a file of the UI.
//!
//! The files are served by `StaticFilesMiddleware` of `my-http-server`, and it is what refuses
//! a path with a `..` segment: these tests hold the control port to it whatever the version of
//! the library is.
//!
//! The HTTP/1.1 client is a socket written to by hand: what a test sends is what gets to the
//! wire, a `..` in the path included.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

use crate::settings::GlobalSettings;
use crate::test_ports::free_port;

const TIMEOUT: Duration = Duration::from_secs(5);

const SECRET: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";

/// Paths which leave `./wwwroot` for the root of the crate, each in a spelling of its own.
const OUT_OF_THE_FOLDER: [&str; 10] = [
    "/../Cargo.toml",
    "/assets/../../Cargo.toml",
    "/api/../../Cargo.toml",
    "/%2e%2e/Cargo.toml",
    "/%2E%2E/Cargo.toml",
    "/.%2e/Cargo.toml",
    "/..%2fCargo.toml",
    "/..%5cCargo.toml",
    "/..\\Cargo.toml",
    "/../Cargo.toml?v=1",
];

#[tokio::test]
async fn the_files_of_the_ui_are_served() {
    let port = start_control_port().await;

    let index_html = std::fs::read("wwwroot/index.html").unwrap();
    let app_css = std::fs::read("wwwroot/assets/app.css").unwrap();

    for target in ["/", "/index.html", "/index.html?v=1"] {
        let response = get(port, target).await;
        assert_eq!(response.status, 200, "{target}");
        assert_eq!(response.body, index_html, "{target}");
    }

    let response = get(port, "/assets/app.css").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, app_css);

    // A route of the UI is not a file: the page is served, and the router of the UI takes it
    // from there.
    for target in [
        "/no-such-page",
        "/logs/endpoint/1",
        "/assets/no-such-file.css",
    ] {
        let response = get(port, target).await;
        assert_eq!(response.status, 200, "{target}");
        assert_eq!(response.body, index_html, "{target}");
    }
}

#[tokio::test]
async fn a_path_out_of_the_ui_folder_is_refused() {
    let port = start_control_port().await;

    let cargo_toml = std::fs::read("Cargo.toml").unwrap();

    for target in OUT_OF_THE_FOLDER {
        let response = get(port, target).await;
        assert_eq!(response.status, 403, "{target}");
        assert!(!contains(&response.body, &cargo_toml), "{target}");
    }

    // The files are served after that as they were.
    let response = get(port, "/index.html").await;
    assert_eq!(response.status, 200);
}

/// Enough `..` get to the root of the file system from any directory, and from there to any
/// file the process can read - a private key with the mode 0600 among them.
#[tokio::test]
async fn a_file_of_the_host_is_not_served_by_its_absolute_path() {
    let port = start_control_port().await;

    // On Windows a path from the root is one of the drive the process runs on, and the temp
    // folder may be on another one: the key goes to `target` of the crate there.
    #[cfg(unix)]
    let parent = std::env::temp_dir();
    #[cfg(not(unix))]
    let parent = std::env::current_dir().unwrap().join("target");

    let dir = parent.join(format!("control-port-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();

    let key = dir.join("id_ed25519");
    std::fs::write(&key, SECRET).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // The path of the key from the root of the file system - on Windows without its drive, and
    // with `/` between its parts: `/Users/.../id_ed25519`.
    let key_path = key.to_str().unwrap();
    #[cfg(not(unix))]
    let key_path = key_path[key_path.find('\\').unwrap()..].replace('\\', "/");
    let target = format!("{}{}", "/..".repeat(32), key_path);

    // The path the request is made of is the file.
    assert_eq!(std::fs::read(format!("./wwwroot{target}")).unwrap(), SECRET);

    let response = get(port, &target).await;

    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(response.status, 403);
    assert!(!contains(&response.body, SECRET));
}

/// `http_control_port: 9000` - a bare port: the control port is served on the loopback address,
/// and on no other address of the host.
#[tokio::test]
async fn the_control_port_is_the_hosts_own_by_default() {
    let port = free_port().await;

    let settings: GlobalSettings =
        serde_yaml::from_str(&format!("http_control_port: {port}")).unwrap();

    let addr = settings.get_http_control_addr().unwrap();
    assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], port)));

    super::start_at(addr);
    wait_until_served(port).await;

    let response = get(port, "/index.html").await;
    assert_eq!(response.status, 200);

    // A host with an address of its own besides the loopback one: the port is closed there.
    if let Some(ip) = an_address_which_is_not_loopback().await {
        let connect = TcpStream::connect((ip, port));
        let connected = tokio::time::timeout(TIMEOUT, connect).await;
        assert!(!matches!(connected, Ok(Ok(_))), "served on {ip}:{port}");
    }
}

/// `http_control_port: 0.0.0.0:9000` - the whole address: the control port is served on every
/// IPv4 address of the host, the loopback one and the one of its network card.
#[tokio::test]
async fn the_control_port_listens_on_the_address_of_the_settings() {
    let port = free_port().await;

    let settings: GlobalSettings =
        serde_yaml::from_str(&format!("http_control_port: 0.0.0.0:{port}")).unwrap();

    let addr = settings.get_http_control_addr().unwrap();
    assert_eq!(addr, SocketAddr::from(([0, 0, 0, 0], port)));

    super::start_at(addr);
    wait_until_served(port).await;

    let response = get(port, "/index.html").await;
    assert_eq!(response.status, 200);

    if let Some(ip) = an_address_which_is_not_loopback().await {
        let connect = TcpStream::connect((ip, port));
        let connected = tokio::time::timeout(TIMEOUT, connect).await;
        assert!(matches!(connected, Ok(Ok(_))), "not served on {ip}:{port}");
    }
}

/// `GET /api/initialize` and `POST /api/initialize` share the route, each with its method. None of
/// these requests opens a store: the secure state of the tests is never initialized.
#[tokio::test]
async fn initialize_is_served_on_the_control_port() {
    let port = start_control_port().await;

    let response = get(port, "/api/initialize").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"False");

    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    // A key which is not base64 of 32 bytes, a body which is not the JSON, a field nobody reads.
    for body in [
        r#"{"key": "short"}"#.to_string(),
        "not json".to_string(),
        format!(r#"{{"key": "{key}", "network_keys": []}}"#),
        format!(r#"{{"key": "{key}", "network_key": "{key}"}}"#),
    ] {
        let response = post(port, "/api/initialize", "", &body).await;
        assert_eq!(response.status, 400, "{body}");
    }

    // The keys do not travel through a proxy.
    let response = post(
        port,
        "/api/initialize",
        "X-Forwarded-For: 203.0.113.7\r\n",
        &format!(r#"{{"key": "{key}"}}"#),
    )
    .await;
    assert_eq!(response.status, 403);

    let response = get(port, "/api/initialize").await;
    assert_eq!(response.body, b"False");
}

/// The private keys over the encrypted API: only an encrypted call is taken, and it is answered
/// encrypted with its key. The store of the tests is never opened: an installation is refused
/// for that.
#[tokio::test]
async fn the_private_keys_are_read_and_installed_encrypted_only() {
    use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};
    use rust_extensions::date_time::DateTimeAsMicroseconds;

    crate::secure::use_test_network_key();
    let key = HttpBodyEncryptionKey::from_bytes(&crate::secure::TEST_NETWORK_KEY).unwrap();

    let port = start_control_port().await;
    let headers = "Content-Encoding: aes128gcm\r\n";

    let encrypted = |json: &str| {
        EncryptedBody {
            salt: EncryptedBody::random_salt(),
            timestamp: DateTimeAsMicroseconds::now(),
            body: json.as_bytes().to_vec(),
        }
        .encrypt(&key)
    };

    // The list, answered encrypted with the key of the call.
    let response = post_bytes(port, "/api/private-keys/v1/list", headers, &encrypted("{}")).await;
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let answer = key.decrypt(&response.body).unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert!(answer["private_keys"].is_array(), "{answer}");

    // An installation reaches the store, which is not open in the tests.
    let call = serde_json::json!({
        "id": "london",
        "private_key": crate::secure::openssh_private_key_for_tests(3, None),
    })
    .to_string();
    let response = post_bytes(port, "/api/private-keys/v1/set", headers, &encrypted(&call)).await;
    assert_eq!(
        response.status,
        503,
        "{}",
        String::from_utf8_lossy(&response.body)
    );

    // A key which is not one is refused for what it is - and not repeated.
    let call = r#"{"id": "london", "private_key": "not a key"}"#;
    let response = post_bytes(port, "/api/private-keys/v1/set", headers, &encrypted(call)).await;
    assert_eq!(response.status, 400);
    assert!(!String::from_utf8_lossy(&response.body).contains("not a key"));

    // In plain text: refused, whatever it says.
    for route in [
        "/api/private-keys/v1/set",
        "/api/private-keys/v1/delete",
        "/api/private-keys/v1/list",
    ] {
        let response = post(port, route, "", r#"{"id": "london"}"#).await;
        assert_eq!(response.status, 415, "{route}");
    }
}

/// The route of a request is outside its encryption: whoever stands between the operator and the
/// proxy can send the body to another route. The sender names the route inside, and a body which
/// names another one is refused. The store of the tests is never opened: a call which is taken is
/// refused for that, with `503`.
#[tokio::test]
async fn a_call_encrypted_for_one_route_is_not_taken_by_another() {
    crate::secure::use_test_network_key();

    let port = start_control_port().await;

    let call = |route: &'static str, body: &'static str| async move {
        let headers = "Content-Encoding: aes128gcm\r\n";
        let response = post_bytes(port, route, headers, &encrypted_with_test_key(body)).await;
        (
            response.status,
            String::from_utf8_lossy(&response.body).to_string(),
        )
    };

    let generate = "POST /api/network-keys/v1/generate\n{\"id\": \"orders\"}";
    let (status, answer) = call("/api/network-keys/v1/generate", generate).await;
    assert_eq!(status, 503, "{answer}");

    for route in [
        "/api/network-keys/v1/delete",
        "/api/network-keys/v1/download",
        "/api/network-keys/v1/list",
        "/api/private-keys/v1/generate",
    ] {
        let (status, answer) = call(route, generate).await;
        assert_eq!(status, 400, "{route}: {answer}");
        assert!(answer.contains("another route"), "{route}: {answer}");
    }

    // `{}` is the body of every list. A route which changes something takes it only when the call
    // names this route.
    for (route, body) in [
        ("/api/gateway-server/v1/delete", "{}"),
        ("/api/secure-settings/v1/set", "{}"),
        ("/api/mcp/v1/admin-mode", "{}"),
        ("/api/mcp/v1/admin-mode", "{\"ip\": \"203.0.113.7\"}"),
    ] {
        let (status, answer) = call(route, body).await;
        assert_eq!(status, 400, "{route}: {answer}");
        assert!(answer.contains("has to name its route"), "{answer}");
    }

    for (route, body) in [
        (
            "/api/gateway-server/v1/delete",
            "POST /api/gateway-server/v1/delete\n{}",
        ),
        (
            "/api/secure-settings/v1/set",
            "POST /api/secure-settings/v1/set\n{}",
        ),
    ] {
        let (status, answer) = call(route, body).await;
        assert_eq!(status, 503, "{route}: {answer}");
    }

    // The address to open admin mode for is not one: refused, and nothing is opened.
    let (status, answer) = call(
        "/api/mcp/v1/admin-mode",
        "{\"minutes\": 10, \"ip\": \"the office\"}",
    )
    .await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer.contains("ip is not an address"), "{answer}");
}

/// `body` as the operator sends it: encrypted with the network key of the tests.
fn encrypted_with_test_key(body: &str) -> Vec<u8> {
    use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};

    let key = HttpBodyEncryptionKey::from_bytes(&crate::secure::TEST_NETWORK_KEY).unwrap();

    EncryptedBody {
        salt: EncryptedBody::random_salt(),
        timestamp: rust_extensions::date_time::DateTimeAsMicroseconds::now(),
        body: body.as_bytes().to_vec(),
    }
    .encrypt(&key)
}

/// The pool of network keys over the encrypted API: only an encrypted call is taken, it is
/// answered encrypted with its key, and a key given is never repeated. The store of the tests is
/// never opened: what needs it is refused for that.
#[tokio::test]
async fn the_network_keys_are_listed_and_set_encrypted_only() {
    use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};
    use rust_extensions::date_time::DateTimeAsMicroseconds;

    crate::secure::use_test_network_key();
    let key = HttpBodyEncryptionKey::from_bytes(&crate::secure::TEST_NETWORK_KEY).unwrap();

    let port = start_control_port().await;
    let headers = "Content-Encoding: aes128gcm\r\n";

    let encrypted = |json: &str| {
        EncryptedBody {
            salt: EncryptedBody::random_salt(),
            timestamp: DateTimeAsMicroseconds::now(),
            body: json.as_bytes().to_vec(),
        }
        .encrypt(&key)
    };

    // The list, answered encrypted with the key of the call: the ids, never a key.
    let response = post_bytes(port, "/api/network-keys/v1/list", headers, &encrypted("{}")).await;
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let answer = key.decrypt(&response.body).unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert!(answer["network_keys"].is_array(), "{answer}");

    // A key which is base64 of 32 bytes reaches the store, which is not open in the tests.
    let call = r#"{"id": "orders", "key": "ERERERERERERERERERERERERERERERERERERERERERE="}"#;
    let response = post_bytes(port, "/api/network-keys/v1/set", headers, &encrypted(call)).await;
    assert_eq!(
        response.status,
        503,
        "{}",
        String::from_utf8_lossy(&response.body)
    );

    for route in [
        "/api/network-keys/v1/generate",
        "/api/network-keys/v1/download",
        "/api/network-keys/v1/delete",
    ] {
        let response = post_bytes(port, route, headers, &encrypted(r#"{"id": "orders"}"#)).await;
        assert_eq!(response.status, 503, "{route}");
    }

    // A key which is not one is refused for what it is - and not repeated.
    let call = r#"{"id": "orders", "key": "c2VjcmV0LWJ1dC1zaG9ydA=="}"#;
    let response = post_bytes(port, "/api/network-keys/v1/set", headers, &encrypted(call)).await;
    assert_eq!(response.status, 400);
    let text = String::from_utf8_lossy(&response.body);
    assert!(!text.contains("c2VjcmV0LWJ1dC1zaG9ydA"), "{text}");
    assert!(text.contains("openssl rand -base64 32"), "{text}");

    // In plain text: refused, whatever it says.
    for route in [
        "/api/network-keys/v1/set",
        "/api/network-keys/v1/generate",
        "/api/network-keys/v1/download",
        "/api/network-keys/v1/delete",
        "/api/network-keys/v1/list",
    ] {
        let response = post(port, route, "", r#"{"id": "orders"}"#).await;
        assert_eq!(response.status, 415, "{route}");
    }
}

/// Nothing here asks for a login, and the browser of the operator reaches the port: a page of
/// another site - under a name which was pointed at this address, or as it is - gets nothing.
#[tokio::test]
async fn a_page_of_another_site_does_not_reach_the_control_port() {
    let port = start_control_port().await;

    let own = format!("localhost:{port}");
    let foreign = format!("another-site.example:{port}");

    let connect = || async { TcpStream::connect(("127.0.0.1", port)).await.unwrap() };

    for target in ["/index.html", "/api/logs/port?id=1", "/swagger", "/mcp"] {
        let response = get_on(connect().await, &foreign, target).await;
        assert_eq!(response.status, 403, "{target}");
        assert!(contains(&response.body, b"http_control_hosts"), "{target}");
    }

    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    for (host, origin, is_taken) in [
        (&own, None, true),
        (&own, Some(format!("http://{own}")), true),
        (
            &own,
            Some("https://another-site.example".to_string()),
            false,
        ),
        (&own, Some("null".to_string()), false),
        (&foreign, Some(format!("http://{foreign}")), false),
    ] {
        let headers = match origin.as_deref() {
            Some(origin) => format!("Origin: {origin}\r\n"),
            None => String::new(),
        };

        let response = post_on(connect().await, host, "/mcp", &headers, ping).await;
        assert_eq!(response.status != 403, is_taken, "{host} {origin:?}");
    }
}

/// The proxy on the other end of a gateway serves this control port under a name of its own, with
/// nothing to set here. A page of another site is one there too.
#[tokio::test]
async fn what_comes_through_a_gateway_is_taken_under_any_name() {
    let port = start_control_port().await;

    let control_port = crate::types::ControlPortAddress {
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        unix_socket: None,
    };

    let connect = || async {
        let stream = TcpStream::connect(control_port.addr).await.unwrap();
        let caller = crate::app::APP_CTX
            .gateway_callers
            .note(&stream, &control_port)
            .unwrap();
        (stream, caller)
    };

    let name = "admin.example.com";

    let (stream, _caller) = connect().await;
    let response = get_on(stream, name, "/index.html").await;
    assert_eq!(response.status, 200);

    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    for (origin, is_taken) in [
        ("https://admin.example.com", true),
        ("https://another-site.example", false),
    ] {
        let headers = format!("Origin: {origin}\r\n");

        let (stream, _caller) = connect().await;
        let response = post_on(stream, name, "/mcp", &headers, ping).await;
        assert_eq!(response.status != 403, is_taken, "{origin}");
    }
}

/// Without admin mode an MCP client changes nothing of the proxy, and does not read the secrets of
/// the dynamic settings file. A file it could write would be applied by the next reload of the
/// operator, or by the next start. (None of the calls would write anything if it were let in.)
#[tokio::test]
async fn an_mcp_client_changes_nothing_without_admin_mode() {
    let port = start_control_port().await;
    let session_id = open_mcp_session(port).await;

    for (tool, arguments) in [
        ("set_dynamic_settings", r#"{"content": "not settings"}"#),
        ("get_dynamic_settings", "{}"),
        (
            "init_ssl_certificate",
            r#"{"cert_id": "no-such", "certificate": "", "private_key": ""}"#,
        ),
        (
            "init_client_certificate_ca",
            r#"{"ca_id": "no-such", "ca": ""}"#,
        ),
        ("generate_private_key", r#"{"id": ""}"#),
        ("set_google_auth", SET_GOOGLE_AUTH),
        ("get_google_auths", "{}"),
        ("get_signed_in_users", "{}"),
        ("delete_google_auth", r#"{"id": "no-such"}"#),
        ("set_secure_settings", r#"{"content": "not settings"}"#),
        ("get_secure_settings", "{}"),
    ] {
        let answer = call_mcp_tool(port, &session_id, tool, arguments).await;
        assert!(contains(&answer, b"MCP admin mode is closed"), "{tool}");
    }
}

/// The admin ui shows who is let in by their sign-in with Google, and where from.
#[tokio::test]
async fn the_admin_ui_is_told_who_is_signed_in() {
    let secure = &crate::app::APP_CTX.secure;
    let id = "of the admin ui";

    secure
        .google_auths
        .add_for_tests(&crate::secure::StoredGoogleAuth {
            id: id.to_string(),
            emails: vec!["ivan@example.com".to_string()],
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![crate::secure::StoredWhitelistedPerson {
                email: "petr@example.com".to_string(),
                ip: "8.8.8.8".to_string(),
            }],
            ..Default::default()
        });

    let now = crate::oauth::now_unix_seconds();
    let token = secure
        .google_sessions
        .issue(
            crate::google_sessions::NewSession {
                google_auth: id,
                email: &crate::types::Email::new("ivan@example.com".to_string()),
                holder: crate::google_sessions::SessionHolder::Browser,
                signed_in: now,
                ip: "203.0.113.5".parse().ok(),
                instead_of: None,
            },
            now,
        )
        .await;

    let port = start_control_port().await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let host = format!("localhost:{port}");
    let response = get_on(stream, &host, "/api/configuration/Current").await;

    secure.google_auths.remove_for_tests(id);
    secure.google_sessions.end(&token).await;

    assert_eq!(response.status, 200);
    assert!(!contains(&response.body, token.as_bytes()));

    let answer: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    let mut users = answer["signed_in_users"].as_array().unwrap().clone();
    users.retain(|user| user["google_auth"] == id);

    let moment = |seconds| crate::oauth::unix_seconds_to_rfc3339(seconds);

    assert_eq!(
        users,
        [
            serde_json::json!({
                "google_auth": id,
                "user": "ivan@example.com",
                "ip": "203.0.113.5",
                "country": null,
                "signed_in": moment(now),
                "until": moment(now + 7 * 24 * 60 * 60),
                "ip_list": null,
            }),
            serde_json::json!({
                "google_auth": id,
                "user": "petr@example.com",
                "ip": "8.8.8.8",
                "country": "USA",
                "signed_in": null,
                "until": null,
                "ip_list": null,
            }),
        ]
    );
}

/// The library writes the arguments of a call which fails to the log, and there is a secret among
/// the ones of `set_google_auth`: a call which is refused is not one which fails.
#[tokio::test]
async fn a_call_with_a_secret_is_refused_and_does_not_fail() {
    let port = start_control_port().await;
    let session_id = open_mcp_session(port).await;

    let failed = br#""isError":true"#;

    let arguments = r#"{"id": "no-such"}"#;
    let answer = call_mcp_tool(port, &session_id, "delete_google_auth", arguments).await;
    assert!(contains(&answer, failed));

    for arguments in [
        SET_GOOGLE_AUTH,
        r#"{"id": 5, "client_secret": "GOCSPX-secret"}"#,
    ] {
        let answer = call_mcp_tool(port, &session_id, "set_google_auth", arguments).await;
        assert!(contains(&answer, b"refused"), "{arguments}");
        assert!(!contains(&answer, failed), "{arguments}");
        assert!(!contains(&answer, b"GOCSPX-secret"), "{arguments}");
    }
}

/// Arguments of `set_google_auth` with nothing wrong in them.
const SET_GOOGLE_AUTH: &str = r#"{"id": "office", "client_id": "1-a.apps.googleusercontent.com", "client_secret": "GOCSPX-secret", "emails": ["ivan@example.com"], "same_ip_session_expiration": 10080, "other_ip_session_expiration": 1440}"#;

const MCP_ACCEPT: &str = "Accept: application/json, text/event-stream\r\n";

/// The id of a new MCP session.
async fn open_mcp_session(port: u16) -> String {
    let initialize = r#"{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}"#;

    let response = post(port, "/mcp", MCP_ACCEPT, initialize).await;
    assert_eq!(response.status, 200);

    response
        .head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| value.trim().to_string())
        .unwrap()
}

/// What `tool` answers in the session.
async fn call_mcp_tool(port: u16, session_id: &str, tool: &str, arguments: &str) -> Vec<u8> {
    let call = format!(
        r#"{{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {{"name": "{tool}", "arguments": {arguments}}}}}"#
    );
    let headers = format!("{MCP_ACCEPT}Mcp-Session-Id: {session_id}\r\n");

    post(port, "/mcp", &headers, &call).await.body
}

/// MCP answers its path in any letter case, so where the requests of a session come from is written
/// down in any: a session of two addresses is nobody's to change the proxy with.
#[tokio::test]
async fn an_mcp_session_is_followed_in_every_spelling_of_the_path() {
    let port = start_control_port().await;
    let ping = r#"{"jsonrpc": "2.0", "id": 1, "method": "ping"}"#;
    let caller_of = |session: &str| crate::app::APP_CTX.mcp_session_callers.get(session);

    for path in ["/mcp", "/MCP", "/Mcp"] {
        let session = format!("a session of two addresses, {path}");
        let from = |ip: &str| format!("Mcp-Session-Id: {session}\r\nX-Forwarded-For: {ip}\r\n");

        let first = post(port, "/mcp", &from("203.0.113.7"), ping).await;
        assert!(
            matches!(
                caller_of(&session),
                crate::app::McpSessionCaller::From(crate::app::CallerIp::Ip(_))
            ),
            "{path}"
        );

        let second = post(port, path, &from("198.51.100.1"), ping).await;
        assert_eq!(first.status, second.status, "{path}");
        assert_eq!(
            caller_of(&session),
            crate::app::McpSessionCaller::Mixed,
            "{path}"
        );
    }
}

/// One POST with a JSON body on a connection of its own; the response is read up to the close.
/// `headers` are more header lines, each ended with `\r\n`.
async fn post(port: u16, target: &str, headers: &str, body: &str) -> Response {
    post_bytes(port, target, headers, body.as_bytes()).await
}

async fn post_bytes(port: u16, target: &str, headers: &str, body: &[u8]) -> Response {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    post_on(stream, &format!("localhost:{port}"), target, headers, body).await
}

/// `POST target` with `body` on `stream`; the response is read up to the close.
async fn post_on(
    mut stream: impl AsyncReadExt + AsyncWriteExt + Unpin,
    host: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> Response {
    let head = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body.len()
    );
    // At once: a refusal closes the connection as soon as it has the head, and a body which comes
    // later resets it - with the answer, when the client has not read it yet.
    let request = [head.as_bytes(), body].concat();
    stream.write_all(&request).await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut received))
        .await
        .expect("no response in time")
        .unwrap();

    let head_end = find(&received, b"\r\n\r\n").expect("no response head") + 4;
    let head = String::from_utf8(received[..head_end].to_vec()).unwrap();

    Response {
        status: head[9..12].parse().unwrap(),
        head,
        body: received[head_end..].to_vec(),
    }
}

/// The control port server on a free port.
async fn start_control_port() -> u16 {
    let port = free_port().await;

    super::start_at(SocketAddr::from(([127, 0, 0, 1], port)));

    wait_until_served(port).await;

    port
}

/// The server binds its port in a task of its own.
async fn wait_until_served(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    panic!("the control port did not start");
}

/// The address the host would send from to the internet - the one of its network card. A udp
/// socket picks it on `connect`, and sends nothing. `None`: the host has no such route.
async fn an_address_which_is_not_loopback() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect("192.0.2.1:9").await.ok()?;
    let ip = socket.local_addr().ok()?.ip();

    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }

    Some(ip)
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}

/// `global_settings.control_unix_socket`: the control port serves the same on the socket. A file
/// a run before left at the path is not in the way.
#[cfg(unix)]
#[tokio::test]
async fn the_control_port_is_served_on_a_unix_socket() {
    let path = std::env::temp_dir().join(format!("mrp-control-{}.sock", std::process::id()));
    let path = path.to_str().unwrap().to_string();
    std::fs::write(&path, b"left by a run before").unwrap();

    super::start_at_unix_socket(&path);

    let stream = connect_to_unix_socket(&path).await;
    let response = get_on(stream, "localhost", "/api/initialize").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"False");

    let index_html = std::fs::read("wwwroot/index.html").unwrap();
    let stream = connect_to_unix_socket(&path).await;
    let response = get_on(stream, "localhost", "/").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, index_html);

    // The keys are taken over the socket: a key which is no key is refused for what it is, not for
    // where it came from.
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let response = post_on(
        stream,
        "localhost",
        "/api/initialize",
        "",
        br#"{"key": "short"}"#,
    )
    .await;
    assert_eq!(response.status, 400);

    // Not through a proxy, on the socket either: a request the proxy relays to it carries the
    // `X-Forwarded-For` the proxy writes.
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let response = post_on(
        stream,
        "localhost",
        "/api/initialize",
        "X-Forwarded-For: 203.0.113.7\r\n",
        br#"{"key": "short"}"#,
    )
    .await;
    assert_eq!(response.status, 403);

    let _ = std::fs::remove_file(&path);
}

/// Whoever gets to the socket has the right to it: neither `Host` nor `Origin` is looked at there.
/// FlUrl writes the path of the socket into `Host` over HTTP/1.1 - no name the control port is
/// reached under.
#[cfg(unix)]
#[tokio::test]
async fn whoever_gets_to_the_unix_socket_is_let_in() {
    use flurl::{body::HttpRequestBody, FlUrl, FlUrlMode};

    let path = std::env::temp_dir().join(format!("mrp-control-any-{}.sock", std::process::id()));
    let path = path.to_str().unwrap().to_string();

    super::start_at_unix_socket(&path);
    connect_to_unix_socket(&path).await;

    let read = |mut response: flurl::FlUrlResponse| async move {
        let body = response.get_body().unwrap().into_string(1024).await;
        (response.get_status_code(), body.unwrap())
    };

    for mode in [FlUrlMode::Http1Hyper, FlUrlMode::Http1NoHyper] {
        let initialize = || {
            FlUrl::new(format!("http+unix://{path}"))
                .update_mode(mode)
                .append_path_segment("api")
                .append_path_segment("initialize")
        };

        let (status, body) = read(initialize().get().await.unwrap()).await;
        assert_eq!((status, body.as_str()), (200, "False"));

        // It gets to the action, which refuses the key for what it is: the store of the tests is
        // never opened.
        let key = HttpRequestBody::as_json(&serde_json::json!({"key": "short"}));
        let (status, body) = read(initialize().post(key).await.unwrap()).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("key is not base64"), "{body}");
    }

    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let origin = "Origin: https://another-site.example\r\n";

    for host in [path.as_str(), "another-site.example"] {
        let stream = connect_to_unix_socket(&path).await;
        let response = post_on(stream, host, "/mcp", origin, ping).await;
        assert_ne!(response.status, 403, "{host}");
    }

    let _ = std::fs::remove_file(&path);
}

/// The control port decrypts a request encrypted with a network key (my-http-server, before the
/// action runs) and refuses a replayed one. The action sees the JSON alone: here `/api/initialize`
/// refuses the key in it for what it is.
#[tokio::test]
async fn an_encrypted_request_is_decrypted_and_a_replay_is_refused() {
    use my_http_server::{EncryptedBody, HttpBodyEncryptionKey};
    use rust_extensions::date_time::DateTimeAsMicroseconds;

    crate::secure::use_test_network_key();
    let key = HttpBodyEncryptionKey::from_bytes(&crate::secure::TEST_NETWORK_KEY).unwrap();

    let port = start_control_port().await;

    let encrypted = |timestamp: DateTimeAsMicroseconds| {
        EncryptedBody {
            salt: EncryptedBody::random_salt(),
            timestamp,
            body: br#"{"key": "short"}"#.to_vec(),
        }
        .encrypt(&key)
    };

    let body = encrypted(DateTimeAsMicroseconds::now());
    let headers = "Content-Encoding: aes128gcm\r\n";

    let response = post_bytes(port, "/api/initialize", headers, &body).await;
    assert_eq!(
        response.status,
        400,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert!(
        String::from_utf8_lossy(&response.body).contains("key is not base64"),
        "{}",
        String::from_utf8_lossy(&response.body)
    );

    // The same bytes once more: a replay.
    let response = post_bytes(port, "/api/initialize", headers, &body).await;
    assert_eq!(
        response.status,
        403,
        "{}",
        String::from_utf8_lossy(&response.body)
    );

    // A sender whose clock is a minute behind.
    let late = DateTimeAsMicroseconds::now().sub(Duration::from_secs(60));
    let response = post_bytes(port, "/api/initialize", headers, &encrypted(late)).await;
    assert_eq!(
        response.status,
        403,
        "{}",
        String::from_utf8_lossy(&response.body)
    );

    // Encrypted with a key the proxy does not have.
    let foreign = HttpBodyEncryptionKey::from_bytes(&[0xa5; 32]).unwrap();
    let body = EncryptedBody {
        salt: EncryptedBody::random_salt(),
        timestamp: DateTimeAsMicroseconds::now(),
        body: br#"{"key": "short"}"#.to_vec(),
    }
    .encrypt(&foreign);
    let response = post_bytes(port, "/api/initialize", headers, &body).await;
    assert_eq!(
        response.status,
        400,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
}

/// A connection of its own to the unix socket at `path`, once it is served.
#[cfg(unix)]
async fn connect_to_unix_socket(path: &str) -> tokio::net::UnixStream {
    for _ in 0..100 {
        if let Ok(stream) = tokio::net::UnixStream::connect(path).await {
            return stream;
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    panic!("the control port is not served on the unix socket {path}");
}

/// One request on a connection of its own; the response is read up to the close.
async fn get(port: u16, target: &str) -> Response {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    get_on(stream, &format!("localhost:{port}"), target).await
}

/// `GET target` on `stream`; the response is read up to the close.
async fn get_on(
    mut stream: impl AsyncReadExt + AsyncWriteExt + Unpin,
    host: &str,
    target: &str,
) -> Response {
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut received))
        .await
        .expect("no response in time")
        .unwrap();

    let head_end = find(&received, b"\r\n\r\n").unwrap_or_else(|| {
        panic!(
            "no response head to {target}: {:?}",
            String::from_utf8_lossy(&received)
        )
    }) + 4;

    let head = String::from_utf8(received[..head_end].to_vec()).unwrap();

    // The body is everything up to the close only when it is not chunked.
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "{head}"
    );

    // `HTTP/1.1 200 OK`
    let status = head[9..12].parse().unwrap();

    Response {
        status,
        head,
        body: received[head_end..].to_vec(),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}
