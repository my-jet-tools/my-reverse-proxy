use crate::encrypted_location::answer_has_body;
use crate::h1_utils::{Http1Headers, HttpContentLength};

use super::ProxyServerError;

/// Where the body of an answer of an h1 upstream ends (RFC 9112 §6.3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnswerFraming {
    /// There is no body: the answer to a `HEAD`, a `204`, a `304`. A length in its head is the one
    /// a `GET` would get, and nothing comes behind the head.
    NoBody,
    /// As the head says: a `Content-Length`, or chunks.
    Framed(HttpContentLength),
    /// The head says nothing, and the body is all that comes until the upstream closes the
    /// connection.
    UntilClose,
}

impl AnswerFraming {
    /// `headers` are parsed from `data`. `Err`: the head gives the length of the body in two ways, or
    /// in one the proxy does not know. The client gets these lines as they came and could go by
    /// the other one - what is left of the body would be the start of its next answer - so the
    /// answer is not passed on, as nginx does not pass it on.
    pub fn of(
        is_head: bool,
        headers: &Http1Headers,
        data: &[u8],
    ) -> Result<Self, ProxyServerError> {
        let has_body = headers
            .get_status_code(data)
            .is_some_and(|status| answer_has_body(is_head, status));

        if !has_body {
            return Ok(Self::NoBody);
        }

        if headers.framing_is_ambiguous {
            return Err(ProxyServerError::HeadersParseError(
                "Content-Length and Transfer-Encoding do not agree on where the body ends",
            ));
        }

        Ok(match headers.content_length {
            HttpContentLength::None => Self::UntilClose,
            content_length => Self::Framed(content_length),
        })
    }

    pub fn has_body(self) -> bool {
        match self {
            Self::NoBody | Self::Framed(HttpContentLength::None | HttpContentLength::Known(0)) => {
                false
            }
            Self::Framed(_) | Self::UntilClose => true,
        }
    }

    /// Whether the connection of the upstream is at the start of its next answer once this one is
    /// taken.
    pub fn leaves_the_connection_open(self) -> bool {
        self != Self::UntilClose
    }

    /// The compiled head of the answer as the client gets it. A body which ends with the
    /// connection of the upstream goes to the client in chunks: the connection of the client goes
    /// on behind it, and the client can tell a whole body from one which broke.
    pub fn head_for_the_client(self, head: &[u8]) -> Vec<u8> {
        const IN_CHUNKS: &[u8] = b"Transfer-Encoding: chunked\r\n\r\n";

        match self {
            Self::NoBody | Self::Framed(_) => head.to_vec(),
            Self::UntilClose => {
                // The empty line which ends the head is written anew, behind the header.
                let headers = head.strip_suffix(crate::consts::HTTP_CR_LF).unwrap_or(head);
                [headers, IN_CHUNKS].concat()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framing_of(is_head: bool, status: &str, headers: &str) -> Result<AnswerFraming, String> {
        let head = format!("HTTP/1.1 {status}\r\n{headers}\r\n");
        let parsed = Http1Headers::try_parse_response(head.as_bytes())?.expect("a whole head");

        AnswerFraming::of(is_head, &parsed, head.as_bytes()).map_err(|err| format!("{err:?}"))
    }

    #[test]
    fn the_end_of_the_body_is_told_by_the_head() {
        for (headers, expected) in [
            (
                "Content-Length: 5\r\n",
                AnswerFraming::Framed(HttpContentLength::Known(5)),
            ),
            (
                "Transfer-Encoding: Chunked\r\n",
                AnswerFraming::Framed(HttpContentLength::Chunked),
            ),
            (
                "Content-Length: 5\r\nX-Note: a\r\nContent-Length: 5\r\n",
                AnswerFraming::Framed(HttpContentLength::Known(5)),
            ),
            ("Content-Type: text/plain\r\n", AnswerFraming::UntilClose),
        ] {
            assert_eq!(
                framing_of(false, "200 OK", headers),
                Ok(expected),
                "{headers}"
            );
        }
    }

    #[test]
    fn an_answer_with_no_body_has_none_whatever_its_head_says() {
        for headers in [
            "",
            "Content-Length: 5\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
        ] {
            for (is_head, status) in [
                (true, "200 OK"),
                (true, "404 Not Found"),
                (false, "204 No Content"),
                (false, "304 Not Modified"),
            ] {
                assert_eq!(
                    framing_of(is_head, status, headers),
                    Ok(AnswerFraming::NoBody),
                    "{is_head} {status} {headers}"
                );
            }
        }
    }

    #[test]
    fn a_head_with_two_ends_of_the_body_is_refused() {
        for headers in [
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: identity\r\nContent-Length: 5\r\n",
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: five\r\n",
            "Content-Length: +5\r\n",
            "Content-Length:\r\n",
        ] {
            let framing = framing_of(false, "200 OK", headers);
            assert!(framing.is_err(), "{headers}: {framing:?}");
        }
    }

    #[test]
    fn a_body_which_ends_with_the_connection_goes_to_the_client_in_chunks() {
        let head = b"HTTP/1.1 200 OK\r\nX-Note: a\r\n\r\n";

        assert_eq!(
            AnswerFraming::UntilClose.head_for_the_client(head),
            b"HTTP/1.1 200 OK\r\nX-Note: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        assert_eq!(AnswerFraming::NoBody.head_for_the_client(head), head);
    }
}
