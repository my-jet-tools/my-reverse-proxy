/// A piece of a request body, on its way from the reader to the worker of the request.
///
/// A body which is over ends with [`Self::End`]. A channel closed without it says that the body
/// broke on the way - the client left in the middle of it, its framing is wrong, it is larger than
/// `max_request_body` - and what went upstream of it is not a whole request: that connection can
/// serve nothing else.
#[derive(Debug, PartialEq)]
pub enum RequestBodyEvent {
    /// Bytes as they came off the client, the framing of a chunked body with them.
    Chunk(Vec<u8>),
    End,
}
