use crate::secure::{SealedFile, SealedFileLookup, SecureKey};

/// Encrypted with the files key of `/api/initialize`, as the secure store it is next to.
const SESSIONS_FILE: SealedFile = SealedFile {
    name: "sessions file",
    magic: b"MRPG",
    version: 1,
    key_info: b"my-reverse-proxy/google-sessions/v1",
};

/// Where the sessions are kept.
pub(super) struct SessionsFile {
    path: String,
    files_key: SecureKey,
}

/// What is in it. Protobuf.
#[derive(Clone, PartialEq, ::prost::Message)]
pub(super) struct StoredSessions {
    #[prost(message, repeated, tag = "1")]
    pub sessions: Vec<StoredSession>,
    #[prost(message, repeated, tag = "2")]
    pub sign_ins: Vec<StoredSignIn>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub(super) struct StoredSession {
    /// The hash of what shows it.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub google_auth: String,
    #[prost(string, tag = "3")]
    pub email: String,
    /// `client_id` of the MCP client which holds it. Empty - a browser does.
    #[prost(string, tag = "4")]
    pub client_id: String,
    #[prost(string, tag = "5")]
    pub resource: String,
    #[prost(int64, tag = "6")]
    pub issued: i64,
    #[prost(int64, tag = "7")]
    pub last_used: i64,
}

/// The last sign-in of a person from an address.
#[derive(Clone, PartialEq, ::prost::Message)]
pub(super) struct StoredSignIn {
    #[prost(string, tag = "1")]
    pub google_auth: String,
    #[prost(string, tag = "2")]
    pub email: String,
    #[prost(bytes = "vec", tag = "3")]
    pub address: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub at: i64,
}

impl SessionsFile {
    pub fn new(path: String, files_key: SecureKey) -> Self {
        Self { path, files_key }
    }

    /// What the file keeps: nothing, if there is none. One which can not be read - it is damaged,
    /// or of a store with another key - is put aside: people sign in again, and the proxy serves.
    pub fn read(&self) -> StoredSessions {
        let reason = match SESSIONS_FILE.read(&self.path, &self.files_key) {
            Ok(SealedFileLookup::Missing) => return StoredSessions::default(),
            Ok(SealedFileLookup::Opened(content)) => match prost::Message::decode(&content[..]) {
                Ok(sessions) => return sessions,
                Err(err) => format!(
                    "the sessions file {} opens, and what is in it can not be read: {err}",
                    self.path
                ),
            },
            Ok(SealedFileLookup::WrongKey) => format!(
                "the sessions file {} does not open with the key of the secure store",
                self.path
            ),
            Err(err) => err,
        };

        let aside = format!("{}.unread-{}", self.path, crate::oauth::now_unix_seconds());
        let put_aside = match std::fs::rename(&self.path, &aside) {
            Ok(()) => format!("it is put aside as {aside}"),
            Err(err) => format!("it can not be put aside: {err}"),
        };

        println!("Google sessions: {reason}; {put_aside}. Everybody signs in again");

        StoredSessions::default()
    }

    pub fn write(&self, sessions: &StoredSessions) -> Result<(), String> {
        SESSIONS_FILE.write(
            &self.path,
            &self.files_key,
            prost::Message::encode_to_vec(sessions),
        )
    }
}
