use crate::h1_utils::Http1HeadersBuilder;

pub struct Http1ResponseBuilder {
    headers: Http1HeadersBuilder,
}

impl Http1ResponseBuilder {
    pub fn new(status_code: u16) -> Self {
        let mut result = Self {
            headers: Http1HeadersBuilder::new(),
        };

        result.headers.push_response_first_line(status_code);

        result
    }

    pub fn add_content_type(mut self, value: &str) -> Self {
        self.headers.push_header("content-type", value);
        self
    }

    pub fn add_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push_header(name, value);
        self
    }

    pub fn build_with_body(self, body: &[u8]) -> Vec<u8> {
        let mut result = self.build_head(body.len() as u64);

        result.extend_from_slice(body);

        result
    }

    /// The head alone, of a response whose body is sent behind it.
    pub fn build_head(mut self, content_length: u64) -> Vec<u8> {
        self.headers
            .push_header("content-length", &content_length.to_string());
        self.headers.push_cl_cr();
        self.headers.into_bytes()
    }
}
