mod settings;
pub use settings::*;

mod buffer_size;
pub use buffer_size::*;

mod timeouts_settings;
pub use timeouts_settings::*;

mod connections_settings;
pub use connections_settings::*;

mod ssl_certificates_settings;
pub use ssl_certificates_settings::*;

mod host_settings;
pub use host_settings::*;
mod end_point_settings;
pub use end_point_settings::*;
mod request_with_header_only_settings;
pub use request_with_header_only_settings::*;
mod location_settings;
pub use location_settings::*;

mod client_certificate_ca_settings;
pub use client_certificate_ca_settings::*;
mod global_settings;
pub use global_settings::*;
mod modify_http_headers_settings;
pub use modify_http_headers_settings::*;
mod http_endpoint_modify_headers_settings;
pub use http_endpoint_modify_headers_settings::*;

mod google_auth_settings;
pub use google_auth_settings::*;
mod oauth_settings;
pub use oauth_settings::*;
mod endpoint_template_settings;
pub use endpoint_template_settings::*;

//mod allowed_users_settings;
//pub use allowed_users_settings::*;
mod endpoint_type_settings;
pub use endpoint_type_settings::*;
mod ssh_config_settings;
pub use ssh_config_settings::*;

mod gateway_server_settings;
pub use gateway_server_settings::*;
mod gateway_client_settings;
pub use gateway_client_settings::*;
mod gateway_signing_key;
pub use gateway_signing_key::*;
mod real_time_configurations_settings;
pub use real_time_configurations_settings::*;

mod home_dir;
pub use home_dir::*;
mod reading_error;
pub use reading_error::*;
mod expand_home;
pub use expand_home::*;
mod settings_file_path;
pub use settings_file_path::*;
// `--settings <file>`: an option of the Windows command line only.
#[cfg(windows)]
mod explicit_settings_file;
#[cfg(windows)]
pub use explicit_settings_file::*;

#[cfg(test)]
mod documentation_tests;
