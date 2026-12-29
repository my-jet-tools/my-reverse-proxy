use std::time::Duration;

use crate::access_log::AccessRecord;
use crate::h1_utils::{Http1Headers, HttpContentLength};
use crate::network_stream::*;

use super::super::H1Reader;
use super::reader::{emit_single_response, ReaderStep};
use super::ResponseQueue;

const END_OF_HEAD: &[u8] = b"\r\n\r\n";

/// How a request is answered by the proxy itself, with nothing of it going upstream: a static page,
/// a file, the `400` of a path, a page of the oauth server.
///
/// The answer does not wait for the body of the request: a client learns at once that nobody needs
/// it. The next request of the connection comes behind the body, so it is read once the answer is on
/// its way, and thrown away.
#[derive(Clone, Copy)]
pub(super) struct OwnAnswer {
    is_head: bool,
    connection_goes_on: bool,
    /// The body on the connection. `None`: it may not come - see [`Self::to`].
    unread_body: Option<HttpContentLength>,
    write_timeout: Duration,
}

impl OwnAnswer {
    /// `buffer`: with the head of the request. `keep_alive`: the endpoint and the client let the
    /// connection go on.
    pub fn to(
        request_headers: &Http1Headers,
        buffer: &[u8],
        keep_alive: bool,
        write_timeout: Duration,
    ) -> Self {
        let (method, _) = request_headers.get_first_line(buffer).get_verb_and_path();
        let content_length = request_headers.content_length;

        // Who waits for a `100 Continue` and gets another answer may send the body, or the next
        // request instead: nobody can tell the one from the other, and the connection ends here.
        let may_not_come = content_length != HttpContentLength::None
            && request_headers
                .find_header_value_str(buffer, b"expect")
                .is_some();

        Self {
            is_head: method == "HEAD",
            connection_goes_on: keep_alive && !may_not_come,
            unread_body: (!may_not_come).then_some(content_length),
            write_timeout,
        }
    }

    /// The body of the request has been read.
    pub fn with_body_read(self) -> Self {
        Self {
            unread_body: Some(HttpContentLength::None),
            ..self
        }
    }

    /// The connection is closed behind this answer, whatever the client and the endpoint would
    /// like.
    pub fn closing(self) -> Self {
        Self {
            connection_goes_on: false,
            ..self
        }
    }

    pub fn is_to_a_head(&self) -> bool {
        self.is_head
    }

    /// Makes `response` - a whole one, or its head - what this request is answered with.
    ///
    /// A `HEAD` is answered with the head alone, with the `content-length` the same request with
    /// `GET` would get: a body sent after it would be read by the client as the start of the next
    /// response.
    pub fn complete(&self, response: &mut Vec<u8>) {
        if self.is_head {
            cut_the_body_off(response);
        }

        if !self.connection_goes_on {
            say_the_connection_closes(response);
        }
    }

    /// Sends `response`, and says what becomes of the connection. The head of the request is off the
    /// buffer.
    pub async fn send<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
        self,
        h1_reader: &mut H1Reader<ReadPart>,
        queue_tx: &ResponseQueue,
        mut response: Vec<u8>,
        access: Option<AccessRecord>,
    ) -> ReaderStep {
        self.complete(&mut response);

        match emit_single_response(queue_tx, self.write_timeout, response, access).await {
            ReaderStep::Continue => self.skip_body(h1_reader).await,
            other => other,
        }
    }

    /// Takes the body of the request off the connection, once the answer is on its way. Behind an
    /// answer which closes the connection too: closed with something unread, it is reset, and the
    /// answer may be lost on its way.
    pub async fn skip_body<ReadPart: NetworkStreamReadPart + Send + Sync + 'static>(
        self,
        h1_reader: &mut H1Reader<ReadPart>,
    ) -> ReaderStep {
        let is_off = match self.unread_body {
            Some(content_length) => h1_reader.discard_body(content_length).await,
            None => false,
        };

        if is_off && self.connection_goes_on {
            ReaderStep::Continue
        } else {
            ReaderStep::Close
        }
    }
}

/// Leaves the head of an HTTP/1.1 response - the status line, the headers and the
/// empty line behind them.
fn cut_the_body_off(response: &mut Vec<u8>) {
    if let Some(end) = end_of_headers(response) {
        response.truncate(end + END_OF_HEAD.len());
    }
}

/// A client which is not told may send its next request on a connection which is about to be closed,
/// and lose it.
pub(super) fn say_the_connection_closes(response: &mut Vec<u8>) {
    const HEADER: &[u8] = b"\r\nConnection: close";

    let Some(end) = end_of_headers(response) else {
        return;
    };

    // Some pages are of a closed connection only, and say it themselves.
    let is_said = response[..end]
        .windows(HEADER.len())
        .any(|window| window.eq_ignore_ascii_case(HEADER));

    if !is_said {
        response.splice(end..end, HEADER.iter().copied());
    }
}

/// Where the last header of `response` ends.
fn end_of_headers(response: &[u8]) -> Option<usize> {
    response
        .windows(END_OF_HEAD.len())
        .position(|window| window == END_OF_HEAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nab\r\n\r\ncd";

    fn completed(is_head: bool, connection_goes_on: bool) -> String {
        let mut response = RESPONSE.to_vec();

        OwnAnswer {
            is_head,
            connection_goes_on,
            unread_body: None,
            write_timeout: Duration::ZERO,
        }
        .complete(&mut response);

        String::from_utf8(response).unwrap()
    }

    #[test]
    fn a_head_is_answered_with_the_head_alone() {
        assert_eq!(completed(false, true).as_bytes(), RESPONSE);
        assert_eq!(
            completed(true, true),
            "HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n"
        );
    }

    #[test]
    fn the_last_answer_of_a_connection_says_so() {
        assert_eq!(
            completed(false, false),
            "HTTP/1.1 200 OK\r\ncontent-length: 8\r\nConnection: close\r\n\r\nab\r\n\r\ncd"
        );
        assert_eq!(
            completed(true, false),
            "HTTP/1.1 200 OK\r\ncontent-length: 8\r\nConnection: close\r\n\r\n"
        );

        let page = crate::error_templates::REQUEST_BODY_TOO_LARGE.to_vec();
        let mut response = page.clone();
        say_the_connection_closes(&mut response);
        assert_eq!(response, page);
    }
}
