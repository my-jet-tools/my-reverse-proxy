use ahash::AHashSet;
use parking_lot::RwLock;

/// So many names have metrics of their own.
const MAX_DOMAINS: usize = 1_000;

/// The one all the others are counted under.
const OTHER: &str = "other";

/// The names the metrics of the endpoints with `track_metrics_by_all_domains` are kept by.
///
/// Such an endpoint counts its requests by the `Host` they come with, and that is whatever a client
/// writes there. Each name is a set of series, in the memory of the proxy and in the Prometheus which
/// reads them: a client must not make them without end.
pub struct MetricDomains {
    names: RwLock<AHashSet<String>>,
}

impl MetricDomains {
    pub fn new() -> Self {
        Self {
            names: RwLock::new(AHashSet::new()),
        }
    }

    /// The name a request to `host` is counted under: the first ones to come have their own.
    pub fn name_of<'h>(&self, host: &'h str) -> &'h str {
        if !is_name_of_a_host(host) {
            return OTHER;
        }

        if self.names.read().contains(host) {
            return host;
        }

        let mut names = self.names.write();

        if names.len() >= MAX_DOMAINS && !names.contains(host) {
            return OTHER;
        }

        names.insert(host.to_string());
        host
    }
}

fn is_name_of_a_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn so_many_names_are_counted_on_their_own_and_the_others_together() {
        let domains = MetricDomains::new();

        for number in 0..MAX_DOMAINS {
            let host = format!("{number}.example.com");
            assert_eq!(domains.name_of(&host), host);
        }

        assert_eq!(domains.name_of("one-more.example.com"), OTHER);
        assert_eq!(domains.name_of("7.example.com"), "7.example.com");
    }

    #[test]
    fn what_is_no_name_of_a_host_is_not_counted_under_its_own() {
        let domains = MetricDomains::new();

        for host in ["", "[", "a b", "a\"b", "\u{e9}.com", &"a".repeat(254)] {
            assert_eq!(domains.name_of(host), OTHER, "{host:?}");
        }

        assert_eq!(domains.name_of("10.0.0.1"), "10.0.0.1");
    }
}
