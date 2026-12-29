use hyper::{header::HeaderName, HeaderMap};

/// The headers a message is read by. No `Connection` takes them away: without them it would be
/// another message - for another host, or with another end.
const HEADERS_OF_THE_MESSAGE: [&[u8]; 3] = [b"host", b"content-length", b"transfer-encoding"];

/// What the `Connection` headers of a message say (RFC 9110 §7.6.1). They are of the connection
/// the message came through, and go no further than it does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionHeader {
    /// `close`: there is nothing more through this connection after the message and its answer.
    pub close: bool,
    /// They name other headers, which go no further either: [`named_by_connection`].
    pub names_headers: bool,
}

impl ConnectionHeader {
    /// Takes in the value of one `Connection` header.
    pub fn add(&mut self, value: &[u8]) {
        for option in options_of(value) {
            if option.eq_ignore_ascii_case(b"close") {
                self.close = true;
            } else if !is_of_the_protocol(option) {
                self.names_headers = true;
            }
        }
    }
}

/// The headers the `Connection` ones among `headers` name.
pub fn named_by_connection<'s>(
    headers: impl Iterator<Item = (&'s [u8], &'s [u8])>,
) -> Vec<&'s [u8]> {
    headers
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"connection"))
        .flat_map(|(_, value)| options_of(value))
        .filter(|option| !is_of_the_protocol(option) && !is_one_of(option, &HEADERS_OF_THE_MESSAGE))
        .collect()
}

/// Whether a header is about the connection its message came through, whatever `Connection`
/// says. `TE: trailers` goes on: this is how a gRPC client says that it reads trailers.
pub fn is_of_the_connection(name: &[u8], value: &[u8]) -> bool {
    match name.len() {
        2 => {
            name.eq_ignore_ascii_case(b"te")
                && !value.trim_ascii().eq_ignore_ascii_case(b"trailers")
        }
        10 => name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive"),
        16 => name.eq_ignore_ascii_case(b"proxy-connection"),
        _ => false,
    }
}

/// Takes away what the headers of a message of the hyper path say of the connection it came
/// through: the ones `Connection` names, and the ones of [`is_of_the_connection`].
pub fn take_away_connection_headers(headers: &mut HeaderMap) {
    let all = || headers.iter().map(|(name, value)| (name, value.as_bytes()));

    let named = named_by_connection(all().map(|(name, value)| (name.as_str().as_bytes(), value)))
        .into_iter()
        .filter_map(|name| HeaderName::from_bytes(name).ok());

    let of_the_connection = all()
        .filter(|(name, value)| is_of_the_connection(name.as_str().as_bytes(), value))
        .map(|(name, _)| name.clone());

    let taken_away: Vec<HeaderName> = named.chain(of_the_connection).collect();

    for name in taken_away {
        headers.remove(name);
    }
}

/// An option of `Connection` which means something by itself, and is no name of a header.
/// `upgrade` is one as well, but `Upgrade` has rules of its own.
fn is_of_the_protocol(option: &[u8]) -> bool {
    is_one_of(option, &[b"close", b"keep-alive", b"upgrade"])
}

fn is_one_of(name: &[u8], names: &[&[u8]]) -> bool {
    names.iter().any(|itm| name.eq_ignore_ascii_case(itm))
}

fn options_of(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&byte| byte == b',')
        .map(|option| option.trim_ascii())
        .filter(|option| !option.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(values: &[&str]) -> ConnectionHeader {
        let mut result = ConnectionHeader::default();
        for value in values {
            result.add(value.as_bytes());
        }
        result
    }

    fn named(headers: &[(&'static str, &'static str)]) -> Vec<&'static [u8]> {
        named_by_connection(
            headers
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
        )
    }

    #[test]
    fn an_ordinary_connection_header_names_no_header() {
        for value in ["keep-alive", " Keep-Alive ", "Upgrade", "", ","] {
            assert_eq!(read(&[value]), ConnectionHeader::default(), "{value}");
            assert!(named(&[("Connection", value)]).is_empty(), "{value}");
        }

        assert!(read(&["Close"]).close);
        assert!(!read(&["Close"]).names_headers);
    }

    #[test]
    fn every_header_named_is_found_in_any_case_and_in_any_of_the_lines() {
        assert!(read(&["keep-alive", "close, X-One"]).close);
        assert!(read(&["keep-alive", "close, X-One"]).names_headers);

        assert_eq!(
            named(&[
                ("X-One", "1"),
                ("connection", " keep-alive,X-One "),
                ("Connection", "TE , close"),
            ]),
            [&b"X-One"[..], b"TE"]
        );
    }

    /// Taken away, they would leave a request for nobody, or a body without its end.
    #[test]
    fn the_headers_a_message_is_read_by_are_not_named() {
        assert!(named(&[("Connection", "Host, Content-Length, transfer-encoding")]).is_empty());
    }

    #[test]
    fn a_message_of_the_hyper_path_goes_on_without_the_headers_of_its_connection() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("host", "a"),
            ("connection", "keep-alive, X-One"),
            ("connection", "X-Two, Host"),
            ("keep-alive", "timeout=5"),
            ("x-one", "1"),
            ("x-one", "2"),
            ("x-two", "3"),
            ("x-three", "4"),
            ("te", "trailers"),
        ] {
            headers.append(name, value.parse().unwrap());
        }

        take_away_connection_headers(&mut headers);

        let left: Vec<&str> = headers.keys().map(|name| name.as_str()).collect();
        assert_eq!(left, ["host", "x-three", "te"]);
    }

    #[test]
    fn the_headers_of_a_connection_are_told_from_the_ones_of_a_request() {
        for (name, value) in [
            ("Connection", "X-One"),
            ("Keep-Alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("TE", "gzip, trailers"),
        ] {
            assert!(
                is_of_the_connection(name.as_bytes(), value.as_bytes()),
                "{name}"
            );
        }

        for (name, value) in [("te", " trailers"), ("X-Keep-Ali", ""), ("Host", "a")] {
            assert!(
                !is_of_the_connection(name.as_bytes(), value.as_bytes()),
                "{name}"
            );
        }
    }
}
