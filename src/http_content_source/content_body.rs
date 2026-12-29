use super::FileStream;

/// A file no bigger than this is read at once: it is held no longer than it takes to hand it over,
/// and its reading fails before anything of the answer is sent. A bigger one goes as a
/// [`FileStream`].
pub const READ_AT_ONCE: u64 = 256 * 1024;

/// The content of an answer the proxy makes itself.
pub enum ContentBody {
    Whole(Vec<u8>),
    /// A file too big to be held whole.
    File(FileStream),
}

impl From<Vec<u8>> for ContentBody {
    fn from(content: Vec<u8>) -> Self {
        Self::Whole(content)
    }
}

#[cfg(test)]
impl ContentBody {
    pub async fn read_whole(self) -> Vec<u8> {
        match self {
            Self::Whole(content) => content,
            Self::File(file) => file.read_whole().await.unwrap(),
        }
    }
}
