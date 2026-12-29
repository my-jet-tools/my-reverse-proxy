use std::{
    future::Future,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, ReadBuf},
    time::Sleep,
};

/// How much of a file is read at a time.
const PIECE_SIZE: u64 = 128 * 1024;

/// An open file on its way to a client: the next piece of it is read once the client has taken the
/// one before. So however big the file is and however slowly it is taken, the proxy holds a few
/// pieces of it.
///
/// The client gets as many bytes as the file had when it was opened - the length its answer
/// begins with. What is written to the file later is not a part of it, and a file which is cut
/// shorter meanwhile breaks the answer.
pub struct FileStream {
    content: Pin<Box<dyn AsyncRead + Send + Sync>>,
    size: u64,
    left: u64,
    /// The room for the piece which is being read.
    piece: Vec<u8>,
    /// How long one piece may take, and when the one which is being read is late.
    read_timeout: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl FileStream {
    pub fn new(
        content: impl AsyncRead + Send + Sync + 'static,
        size: u64,
        read_timeout: Duration,
    ) -> Self {
        Self {
            content: Box::pin(content),
            size,
            left: size,
            piece: Vec::new(),
            read_timeout,
            deadline: None,
        }
    }

    /// The size of the whole file.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The next piece of the file, `None` behind the last one.
    pub async fn next_piece(&mut self) -> io::Result<Option<Vec<u8>>> {
        std::future::poll_fn(|cx| self.poll_piece(cx)).await
    }

    /// All of the file which is left, for what has to have it whole. How much that may be is for
    /// the caller to look at first: see [`Self::size`].
    pub async fn read_whole(mut self) -> io::Result<Vec<u8>> {
        let mut whole = Vec::new();

        while let Some(piece) = self.next_piece().await? {
            whole.extend_from_slice(&piece);
        }

        Ok(whole)
    }

    fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        if self.left == 0 {
            return Poll::Ready(Ok(None));
        }

        if self.piece.is_empty() {
            self.piece = vec![0; self.left.min(PIECE_SIZE) as usize];
        }

        let mut room = ReadBuf::new(&mut self.piece);

        let Poll::Ready(read) = self.content.as_mut().poll_read(cx, &mut room) else {
            let read_timeout = self.read_timeout;
            let deadline = self
                .deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(read_timeout)));

            ready!(deadline.as_mut().poll(cx));
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        };

        self.deadline = None;
        read?;

        let read = room.filled().len();

        if read == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the file became shorter while it was sent",
            )));
        }

        self.left -= read as u64;

        let mut piece = std::mem::take(&mut self.piece);
        piece.truncate(read);

        Poll::Ready(Ok(Some(piece)))
    }
}

/// The body of an answer of the hyper path.
impl Body for FileStream {
    type Data = Bytes;
    type Error = String;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let piece = ready!(self.get_mut().poll_piece(cx)).map_err(|err| err.to_string());

        Poll::Ready(
            piece
                .map(|piece| piece.map(|piece| Frame::data(piece.into())))
                .transpose(),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_millis(100);

    fn content(size: usize) -> Vec<u8> {
        (0..size).map(|no| (no % 251) as u8).collect()
    }

    #[tokio::test]
    async fn a_file_goes_piece_by_piece_as_long_as_it_was_when_it_was_opened() {
        let content = content(PIECE_SIZE as usize * 2 + 10);
        // Something was written to its end since.
        let grown = [&content[..], b"and more"].concat();

        let mut file = FileStream::new(
            io::Cursor::new(grown.clone()),
            content.len() as u64,
            TIMEOUT,
        );
        assert_eq!(file.size(), content.len() as u64);

        let mut pieces = Vec::new();
        while let Some(piece) = file.next_piece().await.unwrap() {
            pieces.push(piece);
        }

        let sizes: Vec<usize> = pieces.iter().map(Vec::len).collect();
        assert_eq!(sizes, [PIECE_SIZE as usize, PIECE_SIZE as usize, 10]);
        assert_eq!(pieces.concat(), content);

        let file = FileStream::new(io::Cursor::new(grown), content.len() as u64, TIMEOUT);
        assert_eq!(file.read_whole().await.unwrap(), content);
    }

    #[tokio::test]
    async fn a_file_which_became_shorter_is_an_error() {
        let mut file = FileStream::new(io::Cursor::new(b"half of".to_vec()), 100, TIMEOUT);

        assert_eq!(file.next_piece().await.unwrap().unwrap(), b"half of");
        assert_eq!(
            file.next_piece().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn a_piece_which_does_not_come_is_not_waited_for_for_good() {
        let (reader, _writer) = tokio::io::duplex(16);
        let mut file = FileStream::new(reader, 100, TIMEOUT);

        assert_eq!(
            file.next_piece().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
