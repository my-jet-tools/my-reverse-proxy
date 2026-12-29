//! A Google of the tests, on a loopback port: it gives a token for the codes it was told of with
//! [`FakeGoogle::knows_code`], and tells whose the token is. Any other code it refuses, as Google
//! does.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::GoogleEndpoints;

#[derive(Default)]
struct State {
    /// The code, then the email of its account and whether Google has verified it.
    codes: HashMap<String, (String, bool)>,
    /// The same by the access token the code was exchanged for.
    tokens: HashMap<String, (String, bool)>,
    /// What was asked for tokens, request by request.
    token_requests: Vec<serde_json::Value>,
}

pub struct FakeGoogle {
    port: u16,
    state: Arc<Mutex<State>>,
}

impl FakeGoogle {
    /// `client_id`: the OAuth client whose sign-ins come here.
    pub async fn start(client_id: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State::default()));

        let accept_state = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, accept_state.clone()));
            }
        });

        super::fakes::register(
            client_id,
            GoogleEndpoints {
                authorize_url: format!("http://127.0.0.1:{port}/authorize"),
                token_url: format!("http://127.0.0.1:{port}/token"),
                user_info_url: format!("http://127.0.0.1:{port}/userinfo"),
            },
        );

        Self { port, state }
    }

    /// Where it sends the browsers to sign in.
    pub fn authorize_url(&self) -> String {
        format!("http://127.0.0.1:{}/authorize", self.port)
    }

    /// `code` is the one of a sign-in of `email`; `verified`: Google has checked that the email is
    /// of the account.
    pub fn knows_code(&self, code: &str, email: &str, verified: bool) {
        self.state
            .lock()
            .unwrap()
            .codes
            .insert(code.to_string(), (email.to_string(), verified));
    }

    pub fn token_requests(&self) -> Vec<serde_json::Value> {
        self.state.lock().unwrap().token_requests.clone()
    }
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let Some((head, body)) = read_request(&mut stream).await else {
        return;
    };

    let path = head.split(' ').nth(1).unwrap_or_default();

    let (status, answer) = {
        let mut state = state.lock().unwrap();

        match path {
            "/token" => state.answer_to_code(&body),
            "/userinfo" => state.answer_to_token(header(&head, "authorization")),
            _ => (404, serde_json::json!({"error": "not_found"})),
        }
    };

    let answer = answer.to_string();
    let response = format!(
        "HTTP/1.1 {status} Any\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    );

    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

impl State {
    fn answer_to_code(&mut self, body: &[u8]) -> (u16, serde_json::Value) {
        let request: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let code = request["code"].as_str().unwrap_or_default().to_string();
        self.token_requests.push(request);

        match self.codes.remove(&code) {
            Some(account) => {
                let token = format!("token-for-{code}");
                self.tokens.insert(token.clone(), account);
                (
                    200,
                    serde_json::json!({"access_token": token, "expires_in": 3599}),
                )
            }
            None => (
                400,
                serde_json::json!({"error": "invalid_grant", "error_description": "Bad Request"}),
            ),
        }
    }

    fn answer_to_token(&self, authorization: Option<&str>) -> (u16, serde_json::Value) {
        let account = authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .and_then(|token| self.tokens.get(token));

        match account {
            Some((email, verified)) => (
                200,
                serde_json::json!({"id": "1", "email": email, "verified_email": verified}),
            ),
            None => (401, serde_json::json!({"error": {"code": 401}})),
        }
    }
}

fn header<'s>(head: &'s str, name: &str) -> Option<&'s str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(header, _)| header.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// The head and the body of one request, the body as long as its `Content-Length`.
async fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    const END_OF_HEAD: &[u8] = b"\r\n\r\n";

    let mut buffer = Vec::new();

    loop {
        if let Some(head_end) = buffer
            .windows(END_OF_HEAD.len())
            .position(|window| window == END_OF_HEAD)
        {
            let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
            let content_length = header(&head, "content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);

            let body = &buffer[head_end + END_OF_HEAD.len()..];

            if body.len() >= content_length {
                return Some((head, body.to_vec()));
            }
        }

        if stream.read_buf(&mut buffer).await.ok()? == 0 {
            return None;
        }
    }
}
