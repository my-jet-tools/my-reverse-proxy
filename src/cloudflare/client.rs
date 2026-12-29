use std::net::{IpAddr, SocketAddr};

use crate::types::ConnectionIp;

use super::CloudflareIpRanges;

/// The header Cloudflare puts the address of its visitor in. Cloudflare always writes it itself,
/// whatever the visitor sent under the name - so it is the client's address exactly when the
/// request came from Cloudflare.
pub const CF_CONNECTING_IP: &str = "cf-connecting-ip";

/// `cloudflare:` of an endpoint - whether its requests come through Cloudflare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloudflareMode {
    /// Not set: each request is served by the rules of the way it came. From the networks of
    /// Cloudflare - by the rules of [`Self::Always`]; from anywhere else, or before the networks
    /// are read - by the rules of [`Self::Never`].
    #[default]
    Auto,
    /// `cloudflare: true`: the hostname is proxied by Cloudflare, and nothing else may reach it.
    /// A connection is taken from the networks of Cloudflare only, and the client of a request is
    /// its `CF-Connecting-IP`.
    Always,
    /// `cloudflare: false`: the hostname is not proxied by Cloudflare. The client of a request is
    /// the peer of the connection, whoever it is - a Cloudflare server too.
    Never,
}

impl CloudflareMode {
    /// Of `cloudflare:` as the settings write it: not set - [`Self::Auto`].
    pub fn from_setting(value: Option<bool>) -> Self {
        match value {
            None => Self::Auto,
            Some(true) => Self::Always,
            Some(false) => Self::Never,
        }
    }

    /// As the settings write it - `None`: not set.
    pub fn as_setting(self) -> Option<bool> {
        match self {
            Self::Auto => None,
            Self::Always => Some(true),
            Self::Never => Some(false),
        }
    }

    /// Whether a request on a connection from `peer` is served by the rules of Cloudflare: its
    /// client is its `CF-Connecting-IP`, and a request without one valid closes the connection.
    /// On [`Self::Always`] every request is - one from elsewhere closes the connection.
    pub fn through_cloudflare(self, peer: &ConnectionIp, ranges: &CloudflareIpRanges) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => peer.get_ip_addr().and_then(|ip| ranges.contains(ip)) == Some(true),
        }
    }

    /// [`Self::through_cloudflare`] against the networks the proxy read.
    pub fn is_through_cloudflare(self, peer: &ConnectionIp) -> bool {
        self.through_cloudflare(peer, &crate::app::APP_CTX.cloudflare_ip_ranges)
    }
}

/// What is wrong with a connection, or with one of its requests, on its way to an endpoint.
///
/// All but [`Deviation::CloudflarePeerWithoutFlag`] close the connection without a word: a browser
/// can not end up in any of them, only a request made to get around Cloudflare can - or a zone of
/// Cloudflare told to take a header away. The ones of a header of `request_with_header_only` are of
/// an endpoint with it (see [`crate::required_headers`]), the others of a request served by the
/// rules of Cloudflare (see [`CloudflareMode::through_cloudflare`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deviation {
    /// The networks of Cloudflare are not read yet, so nobody can be told to be Cloudflare.
    RangesNotLoaded,
    /// The connection is not from Cloudflare.
    NotCloudflarePeer,
    /// From Cloudflare, with no `CF-Connecting-IP`: only a rule of a zone takes it away.
    MissingCfConnectingIp,
    /// From Cloudflare, with more than one `CF-Connecting-IP`.
    SeveralCfConnectingIp,
    /// From Cloudflare, with a `CF-Connecting-IP` which is not an address - as it came, made
    /// safe to write down (see [`printable`]).
    InvalidCfConnectingIp(String),
    /// A Cloudflare server reached a `cloudflare: false` endpoint: the hostname is likely proxied
    /// by Cloudflare while the settings say it is not. Served - the upstream is told the address
    /// of the Cloudflare server, which nobody can fake - and only noted.
    CloudflarePeerWithoutFlag,
    /// A request without a header of `request_with_header_only` of its endpoint - the name, in
    /// lowercase, as the settings write it.
    MissingRequiredHeader(String),
    /// A request with a header of `request_with_header_only` more than once.
    SeveralRequiredHeader(String),
    /// A request with a header of `request_with_header_only` of another value - which is never
    /// written down.
    WrongRequiredHeader(String),
}

impl Deviation {
    /// The reason, as the journal writes it.
    pub fn as_code(&self) -> &'static str {
        match self {
            Self::RangesNotLoaded => "cloudflare_ranges_not_loaded",
            Self::NotCloudflarePeer => "not_cloudflare_peer",
            Self::MissingCfConnectingIp => "no_cf_connecting_ip",
            Self::SeveralCfConnectingIp => "several_cf_connecting_ip",
            Self::InvalidCfConnectingIp(_) => "bad_cf_connecting_ip",
            Self::CloudflarePeerWithoutFlag => "cloudflare_peer_without_flag",
            Self::MissingRequiredHeader(_) => "no_required_header",
            Self::SeveralRequiredHeader(_) => "several_required_header",
            Self::WrongRequiredHeader(_) => "wrong_required_header",
        }
    }

    /// The header of `request_with_header_only` the deviation is of.
    pub fn required_header(&self) -> Option<&str> {
        match self {
            Self::MissingRequiredHeader(name)
            | Self::SeveralRequiredHeader(name)
            | Self::WrongRequiredHeader(name) => Some(name),
            _ => None,
        }
    }

    pub fn closes_connection(&self) -> bool {
        !matches!(self, Self::CloudflarePeerWithoutFlag)
    }
}

/// Who a request is of.
#[derive(Debug, Clone, Copy)]
pub struct RequestClient {
    /// The client: the peer of the connection - or, on a request served by the rules of
    /// Cloudflare, the address of its `CF-Connecting-IP`. The allow-lists, the country, the logs
    /// and `${ENDPOINT_IP}` are of it.
    pub ip: ConnectionIp,
    /// The Cloudflare server the request came through - the peer of the connection - when `ip`
    /// is of `CF-Connecting-IP`.
    pub cloudflare_edge: Option<IpAddr>,
}

impl RequestClient {
    pub fn direct(peer: ConnectionIp) -> Self {
        Self {
            ip: peer,
            cloudflare_edge: None,
        }
    }

    pub fn is_via_cloudflare(&self) -> bool {
        self.cloudflare_edge.is_some()
    }

    /// The `X-Forwarded-For` the upstream gets - the proxy's own, never what the client sent:
    /// the client first, then the Cloudflare server it came through. So the first address is the
    /// client on every endpoint, and that is the one an upstream takes.
    ///
    /// `None` for a unix socket: there is no address to write, and the header goes on as the
    /// local process which connected wrote it.
    pub fn x_forwarded_for(&self) -> Option<String> {
        let client = self.ip.get_ip_addr()?;

        match self.cloudflare_edge {
            Some(edge) => Some(format!("{client}, {edge}")),
            None => Some(client.to_string()),
        }
    }

    /// Whether a request header named `name`, as the client sent it, is taken away: one which
    /// tells who the client is, and is not the proxy's to pass on.
    ///
    /// - `X-Forwarded-For` always: it is written anew.
    /// - `Forwarded`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP` and `X-Cluster-Client-IP`
    ///   always: nobody the proxy trusts writes them, and there are frameworks which look for the
    ///   address of the client in one of them before `X-Forwarded-For`.
    /// - What Cloudflare writes - `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-IPCountry` -
    ///   unless the request is served by the rules of Cloudflare: on any other it is the client's
    ///   own word.
    ///
    /// Nothing is taken away on a unix socket: a local process is not the internet, and it gets
    /// no address of the proxy's in their place.
    pub fn takes_away_header(&self, name: &[u8]) -> bool {
        if self.ip.get_ip_addr().is_none() {
            return false;
        }

        const ALWAYS: [&str; 6] = [
            "x-forwarded-for",
            "forwarded",
            "x-real-ip",
            "true-client-ip",
            "x-client-ip",
            "x-cluster-client-ip",
        ];
        const WRITTEN_BY_CLOUDFLARE: [&str; 3] =
            [CF_CONNECTING_IP, "cf-connecting-ipv6", "cf-ipcountry"];

        if ALWAYS.iter().any(|header| header_name_is(name, header)) {
            return true;
        }

        !self.is_via_cloudflare()
            && WRITTEN_BY_CLOUDFLARE
                .iter()
                .any(|header| header_name_is(name, header))
    }
}

/// What a connection from `peer` to an endpoint of `mode` is up to, as soon as it is known which
/// endpoint: `None` - nothing. See [`Deviation::closes_connection`].
pub fn peer_deviation(
    mode: CloudflareMode,
    peer: &ConnectionIp,
    ranges: &CloudflareIpRanges,
) -> Option<Deviation> {
    let peer_is_cloudflare = peer.get_ip_addr().map(|ip| ranges.contains(ip));

    match mode {
        CloudflareMode::Always => match peer_is_cloudflare {
            Some(Some(true)) => None,
            Some(None) => Some(Deviation::RangesNotLoaded),
            // A unix socket is no Cloudflare server either.
            Some(Some(false)) | None => Some(Deviation::NotCloudflarePeer),
        },
        CloudflareMode::Never => match peer_is_cloudflare {
            Some(Some(true)) => Some(Deviation::CloudflarePeerWithoutFlag),
            _ => None,
        },
        // Cloudflare or not, the connection is served by the rules of the way it came.
        CloudflareMode::Auto => None,
    }
}

/// Who a request on a connection from `peer` to an endpoint of `mode` is of. Served by the rules
/// of Cloudflare ([`CloudflareMode::through_cloudflare`]): the address of its one
/// `CF-Connecting-IP` (`cf_connecting_ip` - every value it came with, asked for only then), when
/// the connection is from Cloudflare; anything else is a deviation which closes the connection.
/// Otherwise: the peer.
///
/// Asked for every request, not for the connection: Cloudflare sends the requests of all its
/// visitors through the connections it keeps to the origin.
pub fn request_client<'h, I>(
    mode: CloudflareMode,
    peer: ConnectionIp,
    cf_connecting_ip: impl FnOnce() -> I,
    ranges: &CloudflareIpRanges,
) -> Result<RequestClient, Deviation>
where
    I: IntoIterator<Item = &'h [u8]>,
{
    if !mode.through_cloudflare(&peer, ranges) {
        return Ok(RequestClient::direct(peer));
    }

    if let Some(deviation) = peer_deviation(CloudflareMode::Always, &peer, ranges) {
        return Err(deviation);
    }

    // `peer_deviation` let it through: an address of Cloudflare.
    let Some(edge) = peer.get_ip_addr() else {
        return Err(Deviation::NotCloudflarePeer);
    };

    let mut values = cf_connecting_ip().into_iter();

    let Some(value) = values.next() else {
        return Err(Deviation::MissingCfConnectingIp);
    };

    if values.next().is_some() {
        return Err(Deviation::SeveralCfConnectingIp);
    }

    let client = std::str::from_utf8(value.trim_ascii())
        .ok()
        .and_then(|value| value.parse::<IpAddr>().ok())
        .ok_or_else(|| Deviation::InvalidCfConnectingIp(printable(value)))?;

    Ok(RequestClient {
        // Nothing reads the port of a client: the address is all there is of it.
        ip: ConnectionIp::Tcp(SocketAddr::new(client.to_canonical(), 0)),
        cloudflare_edge: Some(edge.to_canonical()),
    })
}

/// Whether an upstream could read a header named `name` as `header` (written in lowercase). Not
/// only the name in any case: also with whitespace around it (`X-Forwarded-For :`, which HTTP/1.1
/// forbids and a lenient server trims) and with `_` for `-` (`X_Forwarded_For`, which CGI-style
/// servers - PHP, WSGI, Rack - read as the very same `HTTP_X_FORWARDED_FOR`).
pub fn header_name_is(name: &[u8], header: &str) -> bool {
    let name = name.trim_ascii();

    name.len() == header.len()
        && name
            .iter()
            .zip(header.as_bytes())
            .all(|(&byte, &expected)| {
                let byte = match byte {
                    b'_' => b'-',
                    byte => byte.to_ascii_lowercase(),
                };
                byte == expected
            })
}

/// The most of a value from a client a line of the journal takes.
const MAX_PRINTABLE_LEN: usize = 64;

/// `value`, which came from a client, the way it can be written in a line of text: at most
/// [`MAX_PRINTABLE_LEN`] bytes of it, and every byte which is not printable ASCII - a line feed
/// would start a line of its own -, a `"` and a `\` written as `\xNN`.
pub fn printable(value: &[u8]) -> String {
    let mut result = String::with_capacity(value.len().min(MAX_PRINTABLE_LEN) + 3);

    for &byte in value.iter().take(MAX_PRINTABLE_LEN) {
        if (0x20..0x7f).contains(&byte) && byte != b'"' && byte != b'\\' {
            result.push(byte as char);
        } else {
            result.push_str(&format!("\\x{byte:02x}"));
        }
    }

    if value.len() > MAX_PRINTABLE_LEN {
        result.push_str("...");
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudflare::IpCidr;

    fn ranges() -> CloudflareIpRanges {
        let ranges = CloudflareIpRanges::new();
        ranges.replace(vec![
            IpCidr::parse("172.64.0.0/13").unwrap(),
            IpCidr::parse("2400:cb00::/32").unwrap(),
        ]);
        ranges
    }

    fn peer(src: &str) -> ConnectionIp {
        ConnectionIp::Tcp(src.parse().unwrap())
    }

    const CLOUDFLARE: &str = "172.68.1.2:443";
    const STRANGER: &str = "203.0.113.7:5000";

    const ALWAYS: CloudflareMode = CloudflareMode::Always;
    const NEVER: CloudflareMode = CloudflareMode::Never;
    const AUTO: CloudflareMode = CloudflareMode::Auto;

    fn client_of(
        mode: CloudflareMode,
        from: &str,
        values: &[&[u8]],
    ) -> Result<RequestClient, Deviation> {
        request_client(mode, peer(from), || values.iter().copied(), &ranges())
    }

    #[test]
    fn through_cloudflare_the_client_is_of_cf_connecting_ip() {
        let client = client_of(ALWAYS, CLOUDFLARE, &[b" 198.51.100.4 "]).unwrap();

        assert_eq!(
            client.ip.get_ip_addr(),
            Some("198.51.100.4".parse().unwrap())
        );
        assert_eq!(client.cloudflare_edge, Some("172.68.1.2".parse().unwrap()));
        assert_eq!(
            client.x_forwarded_for().as_deref(),
            Some("198.51.100.4, 172.68.1.2")
        );
    }

    #[test]
    fn an_ipv6_client_and_an_ipv6_edge_are_read_as_well() {
        let client = client_of(ALWAYS, "[2400:cb00::7]:443", &[b"2001:db8::1"]).unwrap();

        assert_eq!(
            client.x_forwarded_for().as_deref(),
            Some("2001:db8::1, 2400:cb00::7")
        );
    }

    #[test]
    fn an_edge_on_a_dual_stack_socket_is_its_ipv4_address() {
        let client = client_of(ALWAYS, "[::ffff:172.68.1.2]:443", &[b"198.51.100.4"]).unwrap();

        assert_eq!(
            client.x_forwarded_for().as_deref(),
            Some("198.51.100.4, 172.68.1.2")
        );
    }

    #[test]
    fn a_stranger_on_a_cloudflare_endpoint_is_refused_whatever_it_sends() {
        assert_eq!(
            client_of(ALWAYS, STRANGER, &[b"198.51.100.4"]).unwrap_err(),
            Deviation::NotCloudflarePeer
        );

        #[cfg(unix)]
        assert_eq!(
            request_client(
                ALWAYS,
                ConnectionIp::UnixSocket,
                || [b"198.51.100.4".as_slice()],
                &ranges()
            )
            .unwrap_err(),
            Deviation::NotCloudflarePeer
        );
    }

    #[test]
    fn before_the_networks_are_read_nobody_passes_for_cloudflare() {
        let err = request_client(
            ALWAYS,
            peer(CLOUDFLARE),
            || [b"198.51.100.4".as_slice()],
            &CloudflareIpRanges::new(),
        )
        .unwrap_err();

        assert_eq!(err, Deviation::RangesNotLoaded);
        assert!(err.closes_connection());
    }

    #[test]
    fn cloudflare_without_a_single_valid_cf_connecting_ip_is_refused() {
        assert_eq!(
            client_of(ALWAYS, CLOUDFLARE, &[]).unwrap_err(),
            Deviation::MissingCfConnectingIp
        );
        assert_eq!(
            client_of(ALWAYS, CLOUDFLARE, &[b"198.51.100.4", b"198.51.100.5"]).unwrap_err(),
            Deviation::SeveralCfConnectingIp
        );
        assert_eq!(
            client_of(ALWAYS, CLOUDFLARE, &[b"198.51.100.4, 8.8.8.8"]).unwrap_err(),
            Deviation::InvalidCfConnectingIp("198.51.100.4, 8.8.8.8".to_string())
        );
        assert_eq!(
            client_of(ALWAYS, CLOUDFLARE, &[b"evil\r\nX: 1"]).unwrap_err(),
            Deviation::InvalidCfConnectingIp("evil\\x0d\\x0aX: 1".to_string())
        );
    }

    #[test]
    fn every_deviation_of_a_cloudflare_endpoint_closes_the_connection() {
        for deviation in [
            Deviation::RangesNotLoaded,
            Deviation::NotCloudflarePeer,
            Deviation::MissingCfConnectingIp,
            Deviation::SeveralCfConnectingIp,
            Deviation::InvalidCfConnectingIp(String::new()),
        ] {
            assert!(deviation.closes_connection(), "{deviation:?}");
        }

        assert!(!Deviation::CloudflarePeerWithoutFlag.closes_connection());
    }

    #[test]
    fn without_the_flag_the_client_is_the_peer_whatever_it_sends() {
        for from in [CLOUDFLARE, STRANGER] {
            let client = client_of(NEVER, from, &[b"198.51.100.4"]).unwrap();

            assert_eq!(client.ip.get_ip_addr(), peer(from).get_ip_addr());
            assert!(!client.is_via_cloudflare());
            assert_eq!(
                client.x_forwarded_for(),
                peer(from).get_ip_addr().map(|ip| ip.to_string())
            );
        }
    }

    #[test]
    fn cloudflare_reaching_an_endpoint_without_the_flag_is_noted_not_refused() {
        let ranges = ranges();

        let deviation = peer_deviation(NEVER, &peer(CLOUDFLARE), &ranges).unwrap();
        assert_eq!(deviation, Deviation::CloudflarePeerWithoutFlag);
        assert!(!deviation.closes_connection());

        assert_eq!(peer_deviation(NEVER, &peer(STRANGER), &ranges), None);
        assert_eq!(
            peer_deviation(NEVER, &peer(CLOUDFLARE), &CloudflareIpRanges::new()),
            None
        );
    }

    #[test]
    fn the_peer_check_of_a_cloudflare_endpoint() {
        let ranges = ranges();

        assert_eq!(peer_deviation(ALWAYS, &peer(CLOUDFLARE), &ranges), None);
        assert_eq!(
            peer_deviation(ALWAYS, &peer(STRANGER), &ranges),
            Some(Deviation::NotCloudflarePeer)
        );
        assert_eq!(
            peer_deviation(ALWAYS, &peer(CLOUDFLARE), &CloudflareIpRanges::new()),
            Some(Deviation::RangesNotLoaded)
        );
    }

    #[test]
    fn not_set_is_auto() {
        assert_eq!(CloudflareMode::from_setting(None), AUTO);
        assert_eq!(CloudflareMode::from_setting(Some(true)), ALWAYS);
        assert_eq!(CloudflareMode::from_setting(Some(false)), NEVER);
        assert_eq!(CloudflareMode::default(), AUTO);

        for mode in [AUTO, ALWAYS, NEVER] {
            assert_eq!(CloudflareMode::from_setting(mode.as_setting()), mode);
        }
    }

    #[test]
    fn auto_from_cloudflare_takes_the_client_of_cf_connecting_ip() {
        let client = client_of(AUTO, CLOUDFLARE, &[b"198.51.100.4"]).unwrap();

        assert_eq!(
            client.x_forwarded_for().as_deref(),
            Some("198.51.100.4, 172.68.1.2")
        );
        assert!(!client.takes_away_header(b"CF-Connecting-IP"));
    }

    #[test]
    fn auto_from_cloudflare_without_a_single_valid_cf_connecting_ip_is_refused() {
        assert_eq!(
            client_of(AUTO, CLOUDFLARE, &[]).unwrap_err(),
            Deviation::MissingCfConnectingIp
        );
        assert_eq!(
            client_of(AUTO, CLOUDFLARE, &[b"198.51.100.4", b"198.51.100.5"]).unwrap_err(),
            Deviation::SeveralCfConnectingIp
        );
        assert_eq!(
            client_of(AUTO, CLOUDFLARE, &[b"nobody"]).unwrap_err(),
            Deviation::InvalidCfConnectingIp("nobody".to_string())
        );
    }

    #[test]
    fn auto_from_elsewhere_takes_the_peer_whatever_it_sends() {
        let client = client_of(AUTO, STRANGER, &[b"198.51.100.4"]).unwrap();

        assert!(!client.is_via_cloudflare());
        assert_eq!(client.x_forwarded_for().as_deref(), Some("203.0.113.7"));
        assert!(client.takes_away_header(b"CF-Connecting-IP"));

        // Not even looked at: the client's own word.
        let client = request_client(
            AUTO,
            peer(STRANGER),
            || -> [&[u8]; 0] { panic!("CF-Connecting-IP is read from a stranger") },
            &ranges(),
        )
        .unwrap();
        assert!(!client.is_via_cloudflare());

        #[cfg(unix)]
        assert!(!request_client(
            AUTO,
            ConnectionIp::UnixSocket,
            || [b"198.51.100.4".as_slice()],
            &ranges()
        )
        .unwrap()
        .is_via_cloudflare());
    }

    #[test]
    fn auto_before_the_networks_are_read_takes_everybody_for_a_direct_client() {
        let client = request_client(
            AUTO,
            peer(CLOUDFLARE),
            || [b"198.51.100.4".as_slice()],
            &CloudflareIpRanges::new(),
        )
        .unwrap();

        assert!(!client.is_via_cloudflare());
        assert_eq!(client.x_forwarded_for().as_deref(), Some("172.68.1.2"));
    }

    #[test]
    fn auto_notes_no_peer() {
        let ranges = ranges();

        for from in [CLOUDFLARE, STRANGER] {
            assert_eq!(peer_deviation(AUTO, &peer(from), &ranges), None, "{from}");
        }
        assert_eq!(
            peer_deviation(AUTO, &peer(CLOUDFLARE), &CloudflareIpRanges::new()),
            None
        );
    }

    #[test]
    fn which_requests_are_served_by_the_rules_of_cloudflare() {
        let ranges = ranges();

        assert!(ALWAYS.through_cloudflare(&peer(STRANGER), &ranges));
        assert!(!NEVER.through_cloudflare(&peer(CLOUDFLARE), &ranges));
        assert!(AUTO.through_cloudflare(&peer(CLOUDFLARE), &ranges));
        assert!(AUTO.through_cloudflare(&peer("[::ffff:172.68.1.2]:443"), &ranges));
        assert!(!AUTO.through_cloudflare(&peer(STRANGER), &ranges));
        assert!(!AUTO.through_cloudflare(&peer(CLOUDFLARE), &CloudflareIpRanges::new()));
    }

    #[test]
    fn what_tells_who_the_client_is_is_taken_away_unless_cloudflare_wrote_it() {
        let direct = RequestClient::direct(peer(STRANGER));
        let via_cloudflare = client_of(ALWAYS, CLOUDFLARE, &[b"198.51.100.4"]).unwrap();

        for name in [
            "X-Forwarded-For",
            "x_forwarded_for",
            "Forwarded",
            " X-Real-IP ",
            "True-Client-IP",
            "X-Client-IP",
            "X-Cluster-Client-IP",
        ] {
            assert!(direct.takes_away_header(name.as_bytes()), "{name}");
            assert!(via_cloudflare.takes_away_header(name.as_bytes()), "{name}");
        }

        for name in [
            "CF-Connecting-IP",
            "cf_connecting_ip",
            "CF-Connecting-IPv6",
            "CF-IPCountry",
        ] {
            assert!(direct.takes_away_header(name.as_bytes()), "{name}");
            assert!(!via_cloudflare.takes_away_header(name.as_bytes()), "{name}");
        }

        for name in ["Host", "X-Forwarded-Proto", "X-Forwarded-Host", "CF-Ray"] {
            assert!(!direct.takes_away_header(name.as_bytes()), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn nothing_is_taken_away_on_a_unix_socket() {
        let local = RequestClient::direct(ConnectionIp::UnixSocket);

        assert!(!local.takes_away_header(b"X-Forwarded-For"));
        assert!(!local.takes_away_header(b"CF-Connecting-IP"));
        assert_eq!(local.x_forwarded_for(), None);
    }

    #[test]
    fn a_value_from_a_client_is_written_as_printable_text() {
        assert_eq!(printable(b"1.2.3.4"), "1.2.3.4");
        assert_eq!(printable(b"a\"b\\c\x00\xff"), "a\\x22b\\x5cc\\x00\\xff");
        assert_eq!(printable(&[b'a'; 100]), format!("{}...", "a".repeat(64)));
    }
}
