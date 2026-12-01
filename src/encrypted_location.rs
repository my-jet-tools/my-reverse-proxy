//! A location with `network_key:` - the request bodies it passes on are decrypted on the way in,
//! and the answers to them encrypted on the way out, the way TLS is terminated: a client encrypts
//! as for a service on my-http-server (FlUrl's `encrypted(&key)`, `Content-Encoding: aes128gcm`,
//! RFC 8188), and the upstream gets and gives plain HTTP, with neither a key nor a line of code of
//! its own for it.
//!
//! The keys are the network keys of the secure store, loaded by id over the encrypted API
//! (`/api/network-keys/v1/...`); the location names the ids it takes. Opening a body and refusing
//! a replay are my-http-server's (`BodyEncryptionKeys::open_request_body`), so a body is accepted
//! and refused exactly as a service on my-http-server would do it.
//!
//! What a request gets, by what it brings:
//!
//! | the request | what goes upstream | the answer |
//! |---|---|---|
//! | a body with `Content-Encoding: ...aes128gcm` | the body decrypted, `aes128gcm` off the header | encrypted with the key which opened the body |
//! | no body, `Accept-Encoding: aes128gcm` | as it came | encrypted with the first key of the location the store has |
//! | no body | as it came | as it came |
//! | a body which came plain | nothing: `415` | |
//!
//! A body which does not open is `400`, a replay `403`, a location none of whose keys the store
//! has `503` - the texts of the first two are my-http-server's. Bodies are held whole, both ways:
//! the encryption is of one buffer, so nothing on such a location is streamed.

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::header::{HeaderMap, HeaderValue};
use my_http_server::{BodyEncryptionKey, AES128GCM_CONTENT_ENCODING};

/// A body this large or larger is decrypted or encrypted on the blocking pool: it is CPU work.
const BLOCKING_POOL_FROM: usize = 64 * 1024;

/// A request body as it goes on to the upstream of a location with `network_key`.
pub struct OpenedRequest {
    /// The body decrypted - or the empty body, as it came.
    pub body: Vec<u8>,
    /// The `Content-Encoding` the upstream gets: what the client wrote, without `aes128gcm` - a
    /// compression applied before the encryption stays. `None`: no header.
    pub content_encoding: Option<String>,
    /// The key the answer is encrypted with. `None`: it goes as it comes.
    pub answer_key: Option<BodyEncryptionKey>,
}

/// Why a location with `network_key` refused a request: answered with `status` and `text`, as
/// plain text. The body of the request was read whole, so the connection goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedLocationRefusal {
    pub status: u16,
    pub text: String,
}

impl EncryptedLocationRefusal {
    fn new(status: u16, text: impl Into<String>) -> Self {
        Self {
            status,
            text: text.into(),
        }
    }

    /// `415`: the body came plain. It carries `Accept-Encoding: aes128gcm` - what a 415 for a
    /// content coding says the server takes (RFC 9110 §15.5.16).
    fn must_come_encrypted() -> Self {
        Self::new(
            415,
            format!(
                "The request body has to come encrypted with a network key of this location (Content-Encoding: {AES128GCM_CONTENT_ENCODING}): FlUrl's encrypted(&key)"
            ),
        )
    }

    /// `503`: the store has none of the keys of the location - it is not initialized yet, or the
    /// keys are not loaded. The client is not told which keys.
    fn no_key_installed() -> Self {
        Self::new(
            503,
            "Service Unavailable: the network key of this location is not installed in the proxy",
        )
    }

    /// `400`: a websocket handshake - its frames can be neither decrypted nor encrypted.
    pub fn websocket_refused() -> Self {
        Self::new(
            400,
            "Bad Request: a location with network_key does not pass a websocket on",
        )
    }

    /// `502`: the answer of the upstream could not be taken whole to be encrypted. Why is for the
    /// log: the client is told no more than that.
    pub fn answer_not_encrypted() -> Self {
        Self::new(
            502,
            "Bad Gateway: the answer of the upstream could not be encrypted",
        )
    }

    /// The answer as an HTTP/1.1 response.
    pub fn h1_response(&self) -> Vec<u8> {
        let mut builder = crate::h1_utils::Http1ResponseBuilder::new(self.status)
            .add_content_type("text/plain; charset=utf-8");

        if self.status == 415 {
            builder = builder.add_header("Accept-Encoding", AES128GCM_CONTENT_ENCODING);
        }

        builder.build_with_body(self.text.as_bytes())
    }

    /// The answer as a response of the hyper path.
    pub fn hyper_response(&self) -> hyper::Response<BoxBody<Bytes, String>> {
        let mut builder = hyper::Response::builder()
            .status(self.status)
            .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8");

        if self.status == 415 {
            builder = builder.header(hyper::header::ACCEPT_ENCODING, AES128GCM_CONTENT_ENCODING);
        }

        builder
            .body(
                Full::new(Bytes::from(self.text.clone()))
                    .map_err(crate::to_hyper_error)
                    .boxed(),
            )
            .expect("a status code and two valid headers")
    }
}

/// The request to a location with `network_key: ids`, by its body and by `content_encoding` and
/// `accept_encoding` - every value of each header, joined with `, `. See the table of the module.
///
/// `location_id` and `ip` are for the log of the location, which every refusal goes to.
pub async fn open_request(
    location_id: i64,
    ip: Option<String>,
    ids: &[String],
    content_encoding: Option<&str>,
    accept_encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<OpenedRequest, EncryptedLocationRefusal> {
    let result = decide(ids, content_encoding, accept_encoding, body).await;

    if let Err(refusal) = &result {
        crate::app::APP_CTX.proxy_logs.write_location(
            location_id,
            ip,
            format!(
                "network_key {ids:?}: the request is refused with {}: {}",
                refusal.status, refusal.text
            ),
        );
    }

    result
}

async fn decide(
    ids: &[String],
    content_encoding: Option<&str>,
    accept_encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<OpenedRequest, EncryptedLocationRefusal> {
    let keys = crate::app::APP_CTX.secure.network_key_pool.clone();

    // The standard has an empty body be empty bytes, encrypted or not: nothing is in it to open,
    // and the header of one which says it is encrypted means nothing to the upstream.
    if body.is_empty() {
        let content_encoding = match content_encoding.and_then(before_aes128gcm) {
            Some(before) => non_empty(before),
            None => content_encoding.map(str::to_string),
        };

        let answer_key = if accept_encoding.is_some_and(accepts_aes128gcm) {
            Some(
                keys.first_of(ids)
                    .ok_or_else(EncryptedLocationRefusal::no_key_installed)?,
            )
        } else {
            None
        };

        return Ok(OpenedRequest {
            body,
            content_encoding,
            answer_key,
        });
    }

    let Some(compressed_first) = content_encoding.and_then(before_aes128gcm) else {
        return Err(EncryptedLocationRefusal::must_come_encrypted());
    };

    if keys.first_of(ids).is_none() {
        return Err(EncryptedLocationRefusal::no_key_installed());
    }

    let opened = if body.len() >= BLOCKING_POOL_FROM {
        let ids = ids.to_vec();
        tokio::task::spawn_blocking(move || keys.open_request_body(&ids, &body))
            .await
            .map_err(|err| {
                EncryptedLocationRefusal::new(
                    500,
                    format!("Internal Server Error: decrypting the body did not end: {err}"),
                )
            })?
    } else {
        keys.open_request_body(ids, &body)
    };

    let opened = opened.map_err(|refusal| {
        EncryptedLocationRefusal::new(refusal.status_code(), refusal.to_string())
    })?;

    Ok(OpenedRequest {
        body: opened.body,
        content_encoding: non_empty(compressed_first),
        answer_key: Some(opened.encryption_info.key),
    })
}

/// Whether an answer with `content_encoding` is encrypted already: the upstream encrypted it
/// itself, and it goes as it is.
pub fn is_encrypted_already(content_encoding: Option<&str>) -> bool {
    content_encoding.is_some_and(|value| before_aes128gcm(value).is_some())
}

/// Whether an answer of `status` to a request of `method` has a body to encrypt: not a `HEAD`, not
/// an interim one, a `204` or a `304`.
pub fn answer_has_body(is_head: bool, status: u16) -> bool {
    !is_head && status >= 200 && status != 204 && status != 304
}

/// `body` encrypted with `key`, the way my-http-server encrypts an answer (`encode`): plain
/// aes128gcm, with no clock in it.
pub async fn encrypt_answer(key: &BodyEncryptionKey, body: Vec<u8>) -> Vec<u8> {
    if body.len() < BLOCKING_POOL_FROM {
        return key.encrypt(&body);
    }

    let key = key.clone();

    match tokio::task::spawn_blocking(move || key.encrypt(&body)).await {
        Ok(encrypted) => encrypted,
        // The encryption panics only when the system gives no random bytes for the salt: the
        // answer is never sent plain instead.
        Err(err) => std::panic::resume_unwind(err.into_panic()),
    }
}

/// The whole body of an answer of the hyper path or of an h2 upstream, to encrypt it: at most
/// `max_body` bytes, with no more than `read_timeout` between two frames. Trailers are dropped, as
/// for any answer written as h1. `Err`: why it was not taken, for the log.
pub async fn take_whole_answer(
    body: &mut BoxBody<Bytes, String>,
    read_timeout: std::time::Duration,
    max_body: usize,
) -> Result<Vec<u8>, String> {
    let mut whole = Vec::new();

    loop {
        let frame = match tokio::time::timeout(read_timeout, body.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(None) => return Ok(whole),
            Ok(Some(Err(err))) => return Err(format!("its body broke: {err}")),
            Err(_) => return Err(format!("it sent nothing of its body for {read_timeout:?}")),
        };

        let Ok(data) = frame.into_data() else {
            continue;
        };

        if whole.len().saturating_add(data.len()) > max_body {
            return Err("it is larger than max_buffered_request_body".to_string());
        }

        whole.extend_from_slice(&data);
    }
}

/// An answer of the hyper path, encrypted with `key` - when it has a body which the upstream did
/// not encrypt itself; otherwise as it is. `Err`: its body could not be taken whole, and why.
pub async fn encrypt_hyper_answer(
    response: hyper::Response<BoxBody<Bytes, String>>,
    key: &BodyEncryptionKey,
    is_head: bool,
    read_timeout: std::time::Duration,
    max_body: usize,
) -> Result<hyper::Response<BoxBody<Bytes, String>>, String> {
    if !answer_has_body(is_head, response.status().as_u16())
        || is_encrypted_already(
            header_values(response.headers(), hyper::header::CONTENT_ENCODING).as_deref(),
        )
    {
        return Ok(response);
    }

    let (mut parts, mut body) = response.into_parts();

    let plain = take_whole_answer(&mut body, read_timeout, max_body).await?;
    let encrypted = encrypt_answer(key, plain).await;

    set_answer_headers(&mut parts.headers, encrypted.len());

    Ok(hyper::Response::from_parts(
        parts,
        Full::new(Bytes::from(encrypted))
            .map_err(crate::to_hyper_error)
            .boxed(),
    ))
}

/// The `Content-Encoding` of an encrypted answer: the codings the answer had, then `aes128gcm` -
/// in the order they were applied (RFC 9110 §8.4).
pub fn answer_content_encoding(content_encoding: Option<&str>) -> String {
    match content_encoding
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => format!("{value}, {AES128GCM_CONTENT_ENCODING}"),
        None => AES128GCM_CONTENT_ENCODING.to_string(),
    }
}

/// What `Content-Encoding` lists before `aes128gcm`, when `aes128gcm` is its last coding: the
/// body was encrypted last, and is decrypted first. `""` for `aes128gcm` alone; `None` when the
/// body was not encrypted last. The rule of my-http-server.
fn before_aes128gcm(content_encoding: &str) -> Option<&str> {
    let (before, last) = content_encoding
        .rsplit_once(',')
        .unwrap_or(("", content_encoding));

    last.trim()
        .eq_ignore_ascii_case(AES128GCM_CONTENT_ENCODING)
        .then_some(before)
}

/// Whether `Accept-Encoding` takes `aes128gcm` - and does not refuse it with `;q=0`.
fn accepts_aes128gcm(accept_encoding: &str) -> bool {
    accept_encoding.split(',').any(|item| {
        let mut parts = item.split(';');

        let coding = parts.next().unwrap_or_default().trim();

        if !coding.eq_ignore_ascii_case(AES128GCM_CONTENT_ENCODING) {
            return false;
        }

        !parts.any(|param| {
            let param = param.trim();

            let Some(name) = param.get(..2) else {
                return false;
            };

            name.eq_ignore_ascii_case("q=")
                && param[2..]
                    .trim()
                    .parse::<f32>()
                    .is_ok_and(|weight| weight <= 0.0)
        })
    })
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();

    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

// ---- The heads of the h1 pipeline: compiled heads, written as they go on the wire ----

/// The status code of a compiled h1 answer head: `HTTP/1.1 200 OK` is `200`.
pub fn h1_status_of(head: &[u8]) -> Option<u16> {
    let first_line = h1_head_lines(head).into_iter().next()?;
    let first_line = std::str::from_utf8(first_line).ok()?;

    first_line.split_ascii_whitespace().nth(1)?.parse().ok()
}

/// Every value of the header `name` of a compiled h1 head, joined with `, ` - several lines of one
/// header are one list (RFC 9110 §5.3). `None`: the head has no such header.
pub fn h1_header_values(head: &[u8], name: &str) -> Option<String> {
    let values: Vec<&str> = h1_head_lines(head)
        .into_iter()
        .skip(1)
        .filter_map(|line| {
            let (header, value) = split_header(line)?;
            header.eq_ignore_ascii_case(name).then_some(value)
        })
        .collect();

    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// The compiled head of a request whose body was taken whole: its framing and `Content-Encoding`
/// replaced by those of the body which goes on, and no `Expect` - the body is sent whole, at once.
/// An empty body is told by a `Content-Length: 0` only when the request had framing of its own: a
/// `GET` stays without one.
pub fn h1_request_head(
    head: &[u8],
    content_encoding: Option<&str>,
    content_length: usize,
) -> Vec<u8> {
    let mut added = Vec::with_capacity(2);

    if let Some(content_encoding) = content_encoding {
        added.push(("Content-Encoding", content_encoding.to_string()));
    }

    let had_framing = h1_header_values(head, "content-length").is_some()
        || h1_header_values(head, "transfer-encoding").is_some();

    if content_length > 0 || had_framing {
        added.push(("Content-Length", content_length.to_string()));
    }

    rewrite_h1_head(
        head,
        &[
            "content-length",
            "transfer-encoding",
            "content-encoding",
            "expect",
        ],
        &added,
    )
}

/// The compiled head of an answer whose body was encrypted: `aes128gcm` added to its
/// `Content-Encoding`, the length of the encrypted body, and `Cache-Control: no-store` unless the
/// answer has a `Cache-Control` of its own - what my-http-server's `encode` writes.
pub fn h1_answer_head(head: &[u8], content_length: usize) -> Vec<u8> {
    let content_encoding = h1_header_values(head, "content-encoding");

    let mut added = vec![(
        "Content-Encoding",
        answer_content_encoding(content_encoding.as_deref()),
    )];

    if h1_header_values(head, "cache-control").is_none() {
        added.push(("Cache-Control", "no-store".to_string()));
    }

    added.push(("Content-Length", content_length.to_string()));

    rewrite_h1_head(
        head,
        &["content-length", "transfer-encoding", "content-encoding"],
        &added,
    )
}

/// `head` with every header named in `dropped` (lower case) left out and `added` written at the
/// end. The first line and every other header stay as they are.
fn rewrite_h1_head(head: &[u8], dropped: &[&str], added: &[(&str, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 64);

    for (index, line) in h1_head_lines(head).into_iter().enumerate() {
        if index > 0 {
            if let Some((name, _)) = split_header(line) {
                if dropped
                    .iter()
                    .any(|dropped| name.eq_ignore_ascii_case(dropped))
                {
                    continue;
                }
            }
        }

        out.extend_from_slice(line);
        out.extend_from_slice(crate::consts::HTTP_CR_LF);
    }

    for (name, value) in added {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(crate::consts::HTTP_CR_LF);
    }

    out.extend_from_slice(crate::consts::HTTP_CR_LF);
    out
}

/// The lines of a compiled h1 head - the first line, then the headers - without their line ends,
/// up to the empty line which ends the head.
fn h1_head_lines(head: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = head;

    while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
        let line = &rest[..end];

        if line.is_empty() {
            break;
        }

        lines.push(line);
        rest = &rest[end + 2..];
    }

    lines
}

/// The name and the value of a header line; `None` for a line which is not one, or not text.
fn split_header(line: &[u8]) -> Option<(&str, &str)> {
    let line = std::str::from_utf8(line).ok()?;
    let (name, value) = line.split_once(':')?;
    Some((name.trim(), value.trim()))
}

// ---- The headers of the hyper path ----

/// Every value of the header `name`, joined with `, `. `None`: there is none, or none is text.
pub fn header_values(headers: &HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();

    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// The headers of a request whose body was decrypted: its `Content-Encoding` replaced, and no
/// `Expect`. The framing is the caller's: it writes the length of the body it sends.
pub fn set_request_content_encoding(headers: &mut HeaderMap, content_encoding: Option<&str>) {
    headers.remove(hyper::header::CONTENT_ENCODING);
    headers.remove(hyper::header::EXPECT);

    if let Some(value) = content_encoding.and_then(|value| HeaderValue::from_str(value).ok()) {
        headers.insert(hyper::header::CONTENT_ENCODING, value);
    }
}

/// The headers of an answer whose body was encrypted: `aes128gcm` added to `Content-Encoding`,
/// the length of the encrypted body, and `Cache-Control: no-store` unless there is one.
pub fn set_answer_headers(headers: &mut HeaderMap, content_length: usize) {
    let content_encoding =
        answer_content_encoding(header_values(headers, hyper::header::CONTENT_ENCODING).as_deref());

    headers.remove(hyper::header::CONTENT_ENCODING);
    headers.remove(hyper::header::CONTENT_LENGTH);
    headers.remove(hyper::header::TRANSFER_ENCODING);

    if let Ok(value) = HeaderValue::from_str(&content_encoding) {
        headers.insert(hyper::header::CONTENT_ENCODING, value);
    }

    if !headers.contains_key(hyper::header::CACHE_CONTROL) {
        headers.insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }

    headers.insert(
        hyper::header::CONTENT_LENGTH,
        HeaderValue::from(content_length),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128gcm_last_is_what_was_encrypted_last() {
        assert_eq!(before_aes128gcm("aes128gcm"), Some(""));
        assert_eq!(before_aes128gcm(" AES128GCM "), Some(""));
        assert_eq!(before_aes128gcm("gzip, aes128gcm"), Some("gzip"));
        assert_eq!(before_aes128gcm("gzip,aes128gcm"), Some("gzip"));

        assert_eq!(before_aes128gcm("gzip"), None);
        assert_eq!(before_aes128gcm("aes128gcm, gzip"), None);
        assert_eq!(before_aes128gcm(""), None);

        assert!(is_encrypted_already(Some("gzip, aes128gcm")));
        assert!(!is_encrypted_already(Some("gzip")));
        assert!(!is_encrypted_already(None));
    }

    #[test]
    fn accept_encoding_takes_aes128gcm_unless_its_weight_is_zero() {
        assert!(accepts_aes128gcm("aes128gcm"));
        assert!(accepts_aes128gcm("gzip, AES128GCM"));
        assert!(accepts_aes128gcm("gzip;q=1.0, aes128gcm;q=0.5"));

        assert!(!accepts_aes128gcm("gzip, br"));
        assert!(!accepts_aes128gcm("aes128gcm;q=0"));
        assert!(!accepts_aes128gcm("aes128gcm; Q=0.000"));
        assert!(!accepts_aes128gcm(""));
    }

    #[test]
    fn the_answer_lists_aes128gcm_after_its_codings() {
        assert_eq!(answer_content_encoding(None), "aes128gcm");
        assert_eq!(answer_content_encoding(Some(" ")), "aes128gcm");
        assert_eq!(answer_content_encoding(Some("gzip")), "gzip, aes128gcm");
    }

    #[test]
    fn answers_without_a_body_are_not_encrypted() {
        assert!(answer_has_body(false, 200));
        assert!(answer_has_body(false, 404));
        assert!(!answer_has_body(true, 200));
        assert!(!answer_has_body(false, 204));
        assert!(!answer_has_body(false, 304));
        assert!(!answer_has_body(false, 101));
    }

    const REQUEST_HEAD: &[u8] = b"POST /api/orders HTTP/1.1\r\nHost: orders\r\nContent-Type: application/json\r\ncontent-encoding: gzip, aes128gcm\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n";

    #[test]
    fn the_status_is_the_second_word_of_the_answer_head() {
        assert_eq!(h1_status_of(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(
            h1_status_of(b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\n"),
            Some(404)
        );
        assert_eq!(h1_status_of(b"garbage\r\n\r\n"), None);
    }

    #[test]
    fn header_values_of_a_head_are_one_list() {
        assert_eq!(
            h1_header_values(REQUEST_HEAD, "Content-Encoding").as_deref(),
            Some("gzip, aes128gcm")
        );
        assert_eq!(
            h1_header_values(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\ncontent-encoding: br\r\n\r\n",
                "content-encoding"
            )
            .as_deref(),
            Some("gzip, br")
        );
        assert_eq!(h1_header_values(REQUEST_HEAD, "Accept-Encoding"), None);
    }

    #[test]
    fn a_decrypted_request_goes_on_with_its_plain_framing() {
        let head = h1_request_head(REQUEST_HEAD, Some("gzip"), 42);

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "POST /api/orders HTTP/1.1\r\nHost: orders\r\nContent-Type: application/json\r\nX-Forwarded-For: 10.0.0.1\r\nContent-Encoding: gzip\r\nContent-Length: 42\r\n\r\n"
        );

        let head = h1_request_head(REQUEST_HEAD, None, 0);
        assert!(String::from_utf8(head)
            .unwrap()
            .ends_with("X-Forwarded-For: 10.0.0.1\r\nContent-Length: 0\r\n\r\n"));

        // A request which came with no body and no framing goes on without a length.
        let get = b"GET /api/orders HTTP/1.1\r\nHost: orders\r\nAccept-Encoding: aes128gcm\r\n\r\n";
        assert_eq!(h1_request_head(get, None, 0), get.to_vec());
    }

    #[test]
    fn an_encrypted_answer_says_so() {
        let head = h1_answer_head(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
            100,
        );

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: aes128gcm\r\nCache-Control: no-store\r\nContent-Length: 100\r\n\r\n"
        );

        // A compressed answer is encrypted after; a Cache-Control of the upstream stays.
        let head = h1_answer_head(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nCache-Control: private\r\nContent-Length: 5\r\n\r\n",
            39,
        );

        assert_eq!(
            String::from_utf8(head).unwrap(),
            "HTTP/1.1 200 OK\r\nCache-Control: private\r\nContent-Encoding: gzip, aes128gcm\r\nContent-Length: 39\r\n\r\n"
        );
    }

    #[test]
    fn the_hyper_headers_follow_the_same_rules() {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip, aes128gcm"),
        );
        headers.insert(
            hyper::header::EXPECT,
            HeaderValue::from_static("100-continue"),
        );

        set_request_content_encoding(&mut headers, Some("gzip"));
        assert_eq!(
            headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert!(headers.get(hyper::header::EXPECT).is_none());

        set_request_content_encoding(&mut headers, None);
        assert!(headers.get(hyper::header::CONTENT_ENCODING).is_none());

        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        set_answer_headers(&mut headers, 77);
        assert_eq!(
            headers.get(hyper::header::CONTENT_ENCODING).unwrap(),
            "aes128gcm"
        );
        assert_eq!(
            headers.get(hyper::header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(headers.get(hyper::header::CONTENT_LENGTH).unwrap(), "77");
        assert!(headers.get(hyper::header::TRANSFER_ENCODING).is_none());
    }

    #[test]
    fn a_refusal_is_plain_text_and_a_415_names_the_coding_it_takes() {
        let response =
            String::from_utf8(EncryptedLocationRefusal::must_come_encrypted().h1_response())
                .unwrap();

        assert!(response.starts_with("HTTP/1.1 415"), "{response}");
        assert!(
            response.contains("Accept-Encoding: aes128gcm\r\n"),
            "{response}"
        );
        assert!(response.contains("text/plain"), "{response}");

        let response = EncryptedLocationRefusal::no_key_installed().hyper_response();
        assert_eq!(response.status(), 503);
        assert!(response
            .headers()
            .get(hyper::header::ACCEPT_ENCODING)
            .is_none());
    }
}
