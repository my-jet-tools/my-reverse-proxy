mod resolve_email;
pub use resolve_email::*;

pub const AUTHORIZED_PATH: &str = "/authorized";
pub const LOGOUT_PATH: &str = "/logout";
mod google_endpoints;
pub use google_endpoints::*;
mod handle_google_auth;
mod sign_in_cookie;
pub use sign_in_cookie::*;
mod sign_in_key;
pub use sign_in_key::*;
mod sign_in_outcome;
pub use sign_in_outcome::*;
mod sign_in_page;
pub use sign_in_page::*;
pub mod token;
pub use handle_google_auth::*;

mod utils;
pub use utils::*;

#[cfg(test)]
pub mod test_google;
