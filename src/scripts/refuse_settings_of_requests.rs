use crate::settings::HostSettings;

/// `type: tcp` and `type: mcp` forward bytes, and see no request in them. An endpoint of theirs
/// which is given a limit of the requests, or a check of one, can not apply it, and is refused: it
/// must not pass for an endpoint which has it.
pub fn refuse_settings_of_requests(
    listen_host: &str,
    endpoint_type: &str,
    host_settings: &HostSettings,
) -> Result<(), String> {
    let endpoint = &host_settings.endpoint;

    let of_the_endpoint = [
        ("rate_limit", endpoint.rate_limit.is_some()),
        ("rate_limit_burst", endpoint.rate_limit_burst.is_some()),
        ("max_request_body", endpoint.max_request_body.is_some()),
        ("allowed_origins", endpoint.allowed_origins.is_some()),
        ("load_balancer", endpoint.load_balancer.is_some()),
    ];

    let of_the_locations = host_settings.locations.iter().flat_map(|location| {
        [
            ("rate_limit", location.rate_limit.is_some()),
            ("rate_limit_burst", location.rate_limit_burst.is_some()),
        ]
    });

    let set = of_the_endpoint
        .into_iter()
        .chain(of_the_locations)
        .find(|(_, is_set)| *is_set);

    match set {
        Some((setting, _)) => Err(format!(
            "Endpoint '{listen_host}' is 'type: {endpoint_type}', a forward of bytes with no HTTP \
             layer, so '{setting}' has no meaning - there are no requests to see. Remove \
             '{setting}'. The connections of one client are limited by 'max_connections_per_ip' \
             of 'global_settings'"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(endpoint_line: &str, location_line: &str) -> Result<(), String> {
        let host_settings: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: tcp\n{endpoint_line}\nlocations:\n- proxy_pass_to: 127.0.0.1:9000\n- proxy_pass_to: 127.0.0.1:9001\n{location_line}\n"
        ))
        .unwrap();

        refuse_settings_of_requests("8000", "tcp", &host_settings)
    }

    #[test]
    fn a_limit_or_a_check_of_requests_is_refused_by_its_name() {
        for (endpoint_line, location_line, setting) in [
            ("  rate_limit: 10/s", "", "rate_limit"),
            ("  rate_limit_burst: 10", "", "rate_limit_burst"),
            ("  max_request_body: 1Mb", "", "max_request_body"),
            ("  allowed_origins: []", "", "allowed_origins"),
            ("  load_balancer: [10.0.0.2]", "", "load_balancer"),
            // Not the location which is served: it is written there all the same.
            ("", "  rate_limit: 10/s", "rate_limit"),
            ("", "  rate_limit_burst: 10", "rate_limit_burst"),
        ] {
            let err = check(endpoint_line, location_line).unwrap_err();

            assert!(
                err.contains("'type: tcp'") && err.contains(&format!("'{setting}'")),
                "{endpoint_line}{location_line}: {err}"
            );
        }

        check("  read_timeout: 1000", "  whitelisted_ip: some_list").unwrap();
    }
}
