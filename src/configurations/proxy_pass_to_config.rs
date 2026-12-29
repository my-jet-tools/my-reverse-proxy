use std::{sync::Arc, time::Duration};

use crate::{configurations::MyReverseProxyRemoteEndpoint, types::AllowedHosts};

#[derive(Debug, Clone)]
pub struct StaticContentConfig {
    pub status_code: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl std::fmt::Display for StaticContentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "status_code: {}, content_type: {:?}, body: {}bytes",
            self.status_code,
            self.content_type,
            self.body.len()
        )
    }
}
#[derive(Debug, Clone)]
pub struct ProxyPassFilesPathModel {
    pub files_path: MyReverseProxyRemoteEndpoint,
    pub default_file: Option<String>,
}

impl std::fmt::Display for ProxyPassFilesPathModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.files_path)
    }
}

#[derive(Debug, Clone)]
pub struct ProxyPassToModel {
    pub remote_host: MyReverseProxyRemoteEndpoint,
    /// The path a unix socket of this host is written with after its socket file -
    /// `/var/run/app.sock:/mcp`, see [`super::split_unix_socket_path`]. `remote_host` is the
    /// socket alone then. Any other upstream has its path in `remote_host`.
    pub socket_path_and_query: Option<String>,
    /// `domain_name` of the location: the name an https upstream is asked for, when it is
    /// not the host of `proxy_pass_to`.
    pub server_name: Option<String>,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub pool_tuning: super::PoolTuning,
    /// Whether it may be the control port of this proxy. An upstream of the settings may: the
    /// operator has written it there. One which a request to a `dynamic` location names may not,
    /// unless `allowed_hosts` of the location has it with its port.
    pub may_be_control_port: bool,
}

impl ProxyPassToModel {
    /// The path and the query of `proxy_pass_to` - `/` when it has none. An MCP location sends
    /// every request to it.
    pub fn get_path_and_query(&self) -> &str {
        match self.socket_path_and_query.as_deref() {
            Some(path_and_query) => path_and_query,
            None => self.remote_host.get_path_and_query(),
        }
    }
}

/// `proxy_pass_to` as it was written.
impl std::fmt::Display for ProxyPassToModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.remote_host)?;

        if let Some(path_and_query) = self.socket_path_and_query.as_deref() {
            write!(f, ":{path_and_query}")?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DynamicProxyConfig {
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub allowed_hosts: AllowedHosts,
}

#[derive(Debug, Clone)]
pub enum ProxyPassToConfig {
    Http1(ProxyPassToModel),
    Http2(ProxyPassToModel),
    /// MCP over an HTTP/1 upstream — an `Http1` upstream in every respect that
    /// concerns connecting and pooling; see [`ProxyPassToConfig::is_mcp`] for
    /// what the marker actually changes.
    McpHttp1(ProxyPassToModel),
    /// MCP over an HTTP/2 upstream. Served by the hyper path only (the h1 byte
    /// pipeline has no h2 upstream), so it needs an `http2`/`https2` endpoint.
    McpHttp2(ProxyPassToModel),
    #[cfg(unix)]
    UnixHttp1(ProxyPassToModel),
    #[cfg(unix)]
    UnixHttp2(ProxyPassToModel),
    FilesPath(ProxyPassFilesPathModel),
    Static(Arc<StaticContentConfig>),
    Drop,
    DynamicProxy(Arc<DynamicProxyConfig>),
}

impl std::fmt::Display for ProxyPassToConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyPassToConfig::Http1(proxy_pass)
            | ProxyPassToConfig::McpHttp1(proxy_pass)
            | ProxyPassToConfig::McpHttp2(proxy_pass)
            | ProxyPassToConfig::Http2(proxy_pass) => write!(f, "{proxy_pass}"),
            // An arm of its own: a cfg can not be put on one alternative of a pattern.
            #[cfg(unix)]
            ProxyPassToConfig::UnixHttp1(proxy_pass) | ProxyPassToConfig::UnixHttp2(proxy_pass) => {
                write!(f, "{proxy_pass}")
            }

            ProxyPassToConfig::FilesPath(model) => write!(f, "{}", model),
            ProxyPassToConfig::Static(model) => write!(f, "{}", model),
            ProxyPassToConfig::Drop => f.write_str("drop"),
            ProxyPassToConfig::DynamicProxy(_) => {
                f.write_str(crate::consts::location_type::DYNAMIC)
            }
        }
    }
}

impl ProxyPassToConfig {
    pub fn get_type_as_str(&self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::UnixHttp1(_) => "unix+http1",
            #[cfg(unix)]
            Self::UnixHttp2(_) => "unix+http2",
            Self::Http1(_) => "http1",
            Self::McpHttp1(_) => crate::consts::location_type::MCP,
            Self::McpHttp2(_) => crate::consts::location_type::MCP_H2,
            Self::Http2(_) => "http2",
            Self::FilesPath(_) => "files_path",
            Self::Static(_) => crate::consts::location_type::STATIC,
            Self::Drop => "drop",
            Self::DynamicProxy(_) => crate::consts::location_type::DYNAMIC,
        }
    }

    pub fn is_drop(&self) -> bool {
        matches!(self, Self::Drop)
    }

    /// An MCP location. Connecting and pooling are exactly an `Http1` / `Http2`
    /// upstream's — the marker changes only three things: the request path is
    /// rewritten onto the configured upstream path
    /// ([`crate::h1_remote_connection::mcp_path`]), the
    /// read timeout is the long MCP one (an SSE stream idles for hours), and a
    /// failed upstream drops the client connection instead of substituting an
    /// HTML error page a JSON-RPC client cannot read.
    pub fn is_mcp(&self) -> bool {
        matches!(self, Self::McpHttp1(_) | Self::McpHttp2(_))
    }

    /// Returns the upstream's transport kind (`direct` / `ssh` / `gateway`)
    /// for variants that carry a `MyReverseProxyRemoteEndpoint`. `None` for
    /// static / drop variants that don't reach a remote.
    pub fn remote_endpoint_kind(&self) -> Option<&'static str> {
        match self {
            Self::Http1(m) | Self::McpHttp1(m) | Self::McpHttp2(m) | Self::Http2(m) => {
                Some(m.remote_host.kind_as_str())
            }
            // An arm of its own: a cfg can not be put on one alternative of a pattern.
            #[cfg(unix)]
            Self::UnixHttp1(m) | Self::UnixHttp2(m) => Some(m.remote_host.kind_as_str()),
            Self::FilesPath(m) => Some(m.files_path.kind_as_str()),
            Self::Static(_) | Self::Drop | Self::DynamicProxy(_) => None,
        }
    }
}
