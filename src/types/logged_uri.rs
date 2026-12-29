use std::fmt::{Display, Formatter};

use hyper::Uri;

/// The uri of a request as a log and the console get it: every value of its query is `***`. A query
/// carries tokens and keys the same as a `Cookie` does, and a log is read by others than the
/// application the request is for.
pub struct LoggedUri<'s>(pub &'s Uri);

impl Display for LoggedUri<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if let Some(authority) = self.0.authority() {
            if let Some(scheme) = self.0.scheme_str() {
                write!(f, "{scheme}://")?;
            }

            // Without the `user:password@` it may begin with.
            let host_and_port = authority.as_str().rsplit('@').next().unwrap_or_default();
            f.write_str(host_and_port)?;
        }

        f.write_str(self.0.path())?;

        let Some(query) = self.0.query() else {
            return Ok(());
        };

        for (index, parameter) in query.split('&').enumerate() {
            f.write_str(if index == 0 { "?" } else { "&" })?;

            // One with no name is a value itself.
            if let Some((name, _)) = parameter.split_once('=') {
                write!(f, "{name}=")?;
            }

            if !parameter.is_empty() {
                f.write_str("***")?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_value_of_a_query_is_in_a_log() {
        for (uri, logged) in [
            ("/sse", "/sse"),
            ("/", "/"),
            ("*", "*"),
            ("/sse?token=s3cret", "/sse?token=***"),
            ("/a?x=1&code=s3cret&&y=", "/a?x=***&code=***&&y=***"),
            ("/a?s3cret", "/a?***"),
            ("/a?", "/a?"),
            ("/a?x=s3cret=s3cret", "/a?x=***"),
            (
                "https://mcp.example.com:8443/a?key=s3cret",
                "https://mcp.example.com:8443/a?key=***",
            ),
            ("https://user:s3cret@example.com/a", "https://example.com/a"),
            ("example.com:443", "example.com:443"),
        ] {
            let uri: Uri = uri.parse().unwrap();
            assert_eq!(LoggedUri(&uri).to_string(), logged);
        }
    }
}
