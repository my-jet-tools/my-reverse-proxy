use rust_extensions::slice_of_u8_utils::SliceOfU8Ext;

use crate::h1_utils::H1HeadersFirstLine;

pub struct Http1HeadersBuilder {
    payload: Vec<u8>,
}

impl Http1HeadersBuilder {
    pub fn new() -> Self {
        Self {
            payload: Vec::new(),
        }
    }

    pub fn push_response_first_line(&mut self, status_code: u16) {
        match status_code {
            200 => {
                self.payload.extend_from_slice(b"HTTP/1.1 200 OK");
            }
            401 => {
                self.payload.extend_from_slice(b"HTTP/1.1 401 Unauthorized");
            }
            403 => {
                self.payload.extend_from_slice(b"HTTP/1.1 403 Forbidden");
            }
            404 => {
                self.payload.extend_from_slice(b"HTTP/1.1 404 Not Found");
            }
            405 => {
                self.payload
                    .extend_from_slice(b"HTTP/1.1 405 Method Not Allowed");
            }
            421 => {
                self.payload
                    .extend_from_slice(b"HTTP/1.1 421 Misdirected Request");
            }
            502 => {
                self.payload.extend_from_slice(b"HTTP/1.1 502 Bad Gateway");
            }
            503 => {
                self.payload
                    .extend_from_slice(b"HTTP/1.1 503 Service Temporarily Unavailable");
            }
            other => {
                // Any other configured/proxied status: emit the real code with
                // its canonical reason phrase instead of silently masking it as
                // 503 (e.g. a static location configured with status_code: 400).
                let reason = http::StatusCode::from_u16(other)
                    .ok()
                    .and_then(|s| s.canonical_reason())
                    .unwrap_or("Status");
                self.payload.extend_from_slice(b"HTTP/1.1 ");
                self.payload.extend_from_slice(other.to_string().as_bytes());
                self.payload.push(b' ');
                self.payload.extend_from_slice(reason.as_bytes());
            }
        }

        self.push_cl_cr();
    }

    /// What can not be in a value is written as a space: see [`super::is_out_of_header_values`].
    pub fn push_header(&mut self, name: &str, value: &str) {
        self.payload.extend_from_slice(name.as_bytes());
        self.payload.extend_from_slice(": ".as_bytes());

        let value_start = self.payload.len();
        self.payload.extend_from_slice(value.as_bytes());

        for byte in &mut self.payload[value_start..] {
            if super::is_out_of_header_values(*byte) {
                *byte = b' ';
            }
        }

        self.push_cl_cr();
    }

    pub fn push_content_length(&mut self, size: usize) {
        self.push_header("content-length", size.to_string().as_str());
    }

    pub fn push_cl_cr(&mut self) {
        self.payload.extend_from_slice(crate::consts::HTTP_CR_LF);
    }

    pub fn push_raw_payload(&mut self, buffer: &[u8]) {
        self.payload.extend_from_slice(buffer);
    }

    pub fn push_space(&mut self) {
        self.payload.push(b' ');
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.payload
    }

    pub fn clear(&mut self) {
        self.payload.clear();
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.payload
    }

    pub fn get_first_line<'s>(&'s self) -> H1HeadersFirstLine<'s> {
        let index = self.payload.find_byte_pos(b'\n', 0).unwrap();

        H1HeadersFirstLine {
            data: &self.payload[..index],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_stays_one_header() {
        let mut headers = Http1HeadersBuilder::new();
        headers.push_header("Location", "http://localhost/x?state=a b;c\u{e9}");
        headers.push_header("X-User", "a\r\nX-Another: b\n\0");

        assert_eq!(
            std::str::from_utf8(headers.as_slice()).unwrap(),
            "Location: http://localhost/x?state=a b;c\u{e9}\r\nX-User: a  X-Another: b  \r\n"
        );
    }
}
