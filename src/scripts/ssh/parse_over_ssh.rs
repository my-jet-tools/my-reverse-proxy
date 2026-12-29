use my_ssh::ssh_settings::OverSshConnectionSettings;
use rust_extensions::str_utils::starts_with_case_insensitive;

/// A resource the settings name: `ssh:user@host:port->` with what it is on that host, or the
/// resource alone when it is of this one.
///
/// Read with this, not with `OverSshConnectionSettings::try_parse`: that one panics on a part before
/// the `->` which is written wrong, with all of the source in the message. Here it is an error of the
/// settings like any other, and that part is not in it - a password somebody wrote there is not to
/// get into a log.
pub fn parse_over_ssh(source: &str) -> Result<OverSshConnectionSettings, String> {
    let target = match source.split_once("->") {
        Some((ssh, target)) if starts_with_case_insensitive(ssh, "ssh") => {
            if !is_ssh_host(ssh) {
                return Err(format!(
                    "'ssh:...->{target}': what is read or connected to over ssh is written \
                     ssh:user@host->{target} or ssh:user@host:port->{target}, and the password of \
                     the user goes to the section 'ssh:' of the settings"
                ));
            }

            target
        }
        _ => source,
    };

    OverSshConnectionSettings::try_parse(source)
        .ok_or_else(|| format!("'{target}': '->' is written once, behind the ssh host"))
}

/// `ssh:user@host` or `ssh:user@host:port`, also with `//` in front of the user.
fn is_ssh_host(src: &str) -> bool {
    let mut parts = src.split(':');

    let (Some(scheme), Some(user_and_host)) = (parts.next(), parts.next()) else {
        return false;
    };

    let port_is_one = match parts.next() {
        Some(port) => port.parse::<u16>().is_ok(),
        None => true,
    };

    let Some((user, host)) = user_and_host
        .strip_prefix("//")
        .unwrap_or(user_and_host)
        .split_once('@')
    else {
        return false;
    };

    scheme.eq_ignore_ascii_case("ssh")
        && !user.is_empty()
        && !host.is_empty()
        && !host.contains('@')
        && port_is_one
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_is_of_this_host_or_of_an_ssh_host() {
        for source in [
            "/certs/a.pem",
            "~/a.pem",
            "http://host/a",
            "ssh_keys/id",
            "",
        ] {
            let parsed = parse_over_ssh(source).unwrap();
            assert!(parsed.ssh_credentials.is_none(), "{source}");
            assert_eq!(parsed.remote_resource_string, source);
        }

        for (source, host_port) in [
            ("ssh:root@10.0.0.1:2222->/a.pem", ("10.0.0.1", 2222)),
            ("ssh:root@10.0.0.1->/a.pem", ("10.0.0.1", 22)),
            ("ssh://root@10.0.0.1:22->/a.pem", ("10.0.0.1", 22)),
            ("SSH:root@host->/a.pem", ("host", 22)),
        ] {
            let parsed = parse_over_ssh(source).unwrap();
            let credentials = parsed.ssh_credentials.unwrap();
            assert_eq!(credentials.get_user_name(), "root", "{source}");
            assert_eq!(credentials.get_host_port(), host_port, "{source}");
            assert_eq!(parsed.remote_resource_string, "/a.pem");
        }
    }

    #[test]
    fn an_ssh_host_written_wrong_is_an_error_which_does_not_tell_a_password() {
        for ssh in [
            "ssh",
            "ssh:",
            "ssh:host",
            "ssh:host:22",
            "ssh:@host",
            "ssh:root@",
            "ssh:root@host@host",
            "ssh:root@host:",
            "ssh:root@host:port",
            "ssh:root@host:70000",
            "ssh:root@host:22:22",
            "ssh:root@[::1]:22",
            "ssh:root:qwerty@host",
            "ssh://root:qwerty@host:22",
            "sshd:root@host",
        ] {
            let err = parse_over_ssh(&format!("{ssh}->/a.pem"))
                .err()
                .unwrap_or_else(|| panic!("{ssh} is taken"));

            assert!(err.contains("->/a.pem"), "{ssh}: {err}");
            assert!(!err.contains("qwerty"), "{ssh}: {err}");
        }

        let err = parse_over_ssh("ssh:root@host->/a->/b").err().unwrap();
        assert!(err.contains("'/a->/b'"), "{err}");
    }
}
