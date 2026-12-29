//! The ways people sign in with Google of the secure store over the encrypted API: every call is
//! encrypted with a network key, and answered encrypted with the same key. An endpoint names one
//! with `google_auth: <id>`, and by it the proxy tells who comes to the MCP servers and to the web
//! applications of the endpoint. The secret of the OAuth client is told by no call. See
//! docs/google-sessions.md and docs/secure-parameters.md.

use super::{parse_call, store_refusal, EncryptedCall, EncryptedJsonHttpInput};

mod set_google_auth_action;
pub use set_google_auth_action::*;
mod delete_google_auth_action;
pub use delete_google_auth_action::*;
mod list_google_auths_action;
pub use list_google_auths_action::*;
mod models;
pub use models::*;
