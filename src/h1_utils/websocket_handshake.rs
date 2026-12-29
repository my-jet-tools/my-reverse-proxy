/// Whether an http/1.1 request opens a websocket (RFC 6455 §4.1): a `GET` with `websocket` in
/// `Upgrade`, `upgrade` in `Connection` and a `Sec-WebSocket-Key`. With less than that it is a
/// request like any other - no server may take it for a handshake.
pub fn opens_websocket<'s>(
    method: &[u8],
    headers: impl Iterator<Item = (&'s [u8], &'s [u8])>,
) -> bool {
    if method != b"GET" {
        return false;
    }

    let mut upgrades = false;
    let mut connection_is_upgraded = false;
    let mut has_key = false;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case(b"upgrade") {
            upgrades |= lists(value, b"websocket");
        } else if name.eq_ignore_ascii_case(b"connection") {
            connection_is_upgraded |= lists(value, b"upgrade");
        } else if name.eq_ignore_ascii_case(b"sec-websocket-key") {
            has_key = true;
        }
    }

    upgrades && connection_is_upgraded && has_key
}

/// [`opens_websocket`] of a request of the hyper path.
pub fn hyper_request_opens_websocket(method: &hyper::Method, headers: &hyper::HeaderMap) -> bool {
    opens_websocket(
        method.as_str().as_bytes(),
        headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())),
    )
}

/// Whether `token` is one of the comma separated ones of a header value, in any case.
pub fn lists(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|listed| listed.trim_ascii().eq_ignore_ascii_case(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: (&str, &str) = ("Sec-WebSocket-Key", " dGhlIHNhbXBsZSBub25jZQ==");

    fn opens(method: &str, headers: &[(&str, &str)]) -> bool {
        opens_websocket(
            method.as_bytes(),
            headers
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
        )
    }

    #[test]
    fn a_handshake_opens_a_websocket_however_it_is_written() {
        for (upgrade, connection) in [
            (" websocket", " Upgrade"),
            ("WebSocket", "keep-alive, Upgrade"),
            (" h2c, websocket", "upgrade"),
        ] {
            assert!(
                opens(
                    "GET",
                    &[("Upgrade", upgrade), ("Connection", connection), KEY]
                ),
                "{upgrade} {connection}"
            );
        }

        // As h2 and hyper write the names.
        assert!(opens(
            "GET",
            &[
                ("connection", "keep-alive"),
                ("connection", "upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-key", "x"),
            ]
        ));
    }

    #[test]
    fn a_request_which_lacks_a_part_of_the_handshake_opens_nothing() {
        let upgrade = ("Upgrade", "websocket");
        let connection = ("Connection", "Upgrade");

        assert!(!opens("POST", &[upgrade, connection, KEY]));
        assert!(!opens("GET", &[connection, KEY]));
        assert!(!opens("GET", &[upgrade, KEY]));
        assert!(!opens("GET", &[upgrade, connection]));
        assert!(!opens("GET", &[("Upgrade", "h2c"), connection, KEY]));
        assert!(!opens("GET", &[upgrade, ("Connection", "keep-alive"), KEY]));
        assert!(!opens("GET", &[]));
    }
}
