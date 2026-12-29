//! The admin mode of MCP: opened, for some minutes, only by an encrypted call of the control port,
//! for the address that call comes from - and read by another one.

use super::{parse_call, EncryptedCall, EncryptedJsonHttpInput};

mod set_mcp_admin_mode_action;
pub use set_mcp_admin_mode_action::*;
mod get_mcp_admin_mode_action;
pub use get_mcp_admin_mode_action::*;
