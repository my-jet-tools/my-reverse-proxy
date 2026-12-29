//! An http/1.1 upstream of the tests which answers with the very bytes it is given, and keeps
//! every byte it was sent.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::ambiguous_path_tests::find;

pub(super) struct RawUpstream {
    pub(super) port: u16,
    /// What came through each connection, in the order they were accepted.
    received: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl RawUpstream {
    /// The n-th request gets the n-th of `answers`, whatever connection it comes through, and the
    /// ones past the end of them the last one. An empty one: the connection is closed instead.
    pub(super) async fn start(answers: &'static [&'static [u8]]) -> Self {
        Self::start_as(answers, false).await
    }

    /// The same, and every connection is closed behind its first answer.
    pub(super) async fn start_closing(answers: &'static [&'static [u8]]) -> Self {
        Self::start_as(answers, true).await
    }

    async fn start_as(answers: &'static [&'static [u8]], closes: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let result = Self {
            port: listener.local_addr().unwrap().port(),
            received: Default::default(),
        };

        let received = result.received.clone();
        let request_no = Arc::new(AtomicUsize::new(0));

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connection_no = {
                    let mut received = received.lock().unwrap();
                    received.push(Vec::new());
                    received.len() - 1
                };

                tokio::spawn(serve(
                    stream,
                    received.clone(),
                    connection_no,
                    request_no.clone(),
                    answers,
                    closes,
                ));
            }
        });

        result
    }

    /// What came through each connection.
    pub(super) fn received(&self) -> Vec<String> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect()
    }
}

async fn serve(
    mut stream: TcpStream,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    connection_no: usize,
    request_no: Arc<AtomicUsize>,
    answers: &'static [&'static [u8]],
    closes: bool,
) {
    let mut buffer = [0u8; 4096];
    let mut answered = 0;

    loop {
        // A request which is here whole is answered before anything else is read.
        let request_end = {
            let received = received.lock().unwrap();
            request_len(&received[connection_no][answered..]).map(|len| answered + len)
        };

        if let Some(request_end) = request_end {
            answered = request_end;

            let answer = request_no
                .fetch_add(1, Ordering::Relaxed)
                .min(answers.len() - 1);

            if stream.write_all(answers[answer]).await.is_err()
                || closes
                || answers[answer].is_empty()
            {
                return;
            }

            continue;
        }

        match stream.read(&mut buffer).await {
            Ok(read) if read > 0 => {
                received.lock().unwrap()[connection_no].extend_from_slice(&buffer[..read])
            }
            _ => return,
        }
    }
}

/// How long the request at the start of `received` is, once it is there whole: its head, and as
/// much of a body as its `Content-Length` says.
fn request_len(received: &[u8]) -> Option<usize> {
    let head_len = find(received, b"\r\n\r\n")? + 4;

    let body_len = String::from_utf8_lossy(&received[..head_len])
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);

    (received.len() >= head_len + body_len).then_some(head_len + body_len)
}
