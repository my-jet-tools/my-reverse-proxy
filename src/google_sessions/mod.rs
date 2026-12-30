//! Who comes to an endpoint whose `google_auth:` is kept in the secure store, and until when.
//!
//! A person signs in with Google in the browser. From then on the browser is known by a cookie,
//! and an MCP client - Claude Code, claude.ai - by an access token the proxy issues to it at
//! `/claude/auth`. Each of the two is a [`Session`], kept in an encrypted file next to the secure
//! store. Whose a request is - by the session it comes with and the address it comes from - is
//! told by [`who_is`]: one rule for the MCP servers and the web applications, on both pipelines.
//! The service behind the proxy gets it as `X-Forwarded-User`.
//!
//! The protocol itself is the one of [`crate::oauth`]. See docs/google-sessions.md.

mod anthropic_network;
pub use anthropic_network::*;
mod session_times;
pub use session_times::*;
mod session;
pub use session::*;
mod signed_in_user;
pub use signed_in_user::*;
mod sessions_file;
use sessions_file::*;
mod sessions_state;
use sessions_state::*;
mod google_sessions;
pub use google_sessions::*;
mod pending_sign_ins;
pub use pending_sign_ins::*;
mod visitor;
pub use visitor::*;
mod own_path;
pub use own_path::*;
mod own_request;
pub use own_request::*;
mod cookies;
pub use cookies::*;
mod claude_auth;
mod claude_token;
mod google_sign_in;
mod pages;
pub use claude_token::*;
mod answer_own_path;
pub use answer_own_path::*;
mod check_request;
pub use check_request::*;

#[cfg(test)]
mod sign_in_tests;
#[cfg(test)]
mod test_site;
