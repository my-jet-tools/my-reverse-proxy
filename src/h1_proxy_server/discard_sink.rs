use std::time::Duration;

use crate::network_stream::*;

use super::H1Writer;

/// An [`H1Writer`] which throws away what it gets - so many bytes and no more.
pub struct DiscardSink {
    left: usize,
}

impl DiscardSink {
    pub fn new(max_size: usize) -> Self {
        Self { left: max_size }
    }
}

#[async_trait::async_trait]
impl H1Writer for DiscardSink {
    async fn write_http_payload(
        &mut self,
        _request_id: u64,
        buffer: &[u8],
        _timeout: Duration,
    ) -> Result<(), NetworkError> {
        match self.left.checked_sub(buffer.len()) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => Err(NetworkError::OtherStr(
                "a body nobody needs is too long to be read to its end",
            )),
        }
    }
}
