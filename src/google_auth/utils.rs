use crate::types::*;

/// Where Google sends the browser back to.
pub fn redirect_url(req: &impl HttpRequestReader) -> String {
    format!("{}{}", root_url(req), super::AUTHORIZED_PATH)
}

/// The endpoint as the browser names it.
pub fn root_url(req: &impl HttpRequestReader) -> String {
    format!("https://{}", req.get_host().unwrap_or_default())
}
