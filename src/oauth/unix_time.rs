use rust_extensions::date_time::DateTimeAsMicroseconds;

/// Wall-clock seconds since the unix epoch.
///
/// OAuth speaks in unix seconds (`exp`, `expires_in`), so the conversion happens
/// once here rather than at every call site.
pub fn now_unix_seconds() -> i64 {
    DateTimeAsMicroseconds::now().unix_microseconds / 1_000_000
}

/// The way the control port tells a moment, in the admin ui and over MCP.
pub fn unix_seconds_to_rfc3339(seconds: i64) -> String {
    DateTimeAsMicroseconds::new(seconds * 1_000_000).to_rfc3339()
}
