use my_ssh::ssh_settings::OverSshConnectionSettings;

/// Whether the settings name the file something is loaded from. `None` is no file: neither the
/// settings name one nor was it loaded from one.
pub fn is_same_file_source(
    loaded_from: Option<&OverSshConnectionSettings>,
    settings: Option<&str>,
) -> bool {
    match (loaded_from, settings) {
        (Some(loaded_from), Some(settings)) => super::ssh::parse_over_ssh(settings)
            .is_ok_and(|settings| settings.to_string() == loaded_from.to_string()),
        (None, None) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_compared_as_it_is_read() {
        let is_same = |loaded_from: Option<&str>, settings: Option<&str>| {
            let loaded_from = loaded_from.and_then(OverSshConnectionSettings::try_parse);
            is_same_file_source(loaded_from.as_ref(), settings)
        };

        assert!(is_same(None, None));
        assert!(is_same(Some("~/certs/ca.crt"), Some("~/certs/ca.crt")));
        assert!(is_same(
            Some("ssh:root@10.0.0.1:22->/certs/ca.crt"),
            Some("ssh://root@10.0.0.1->/certs/ca.crt")
        ));

        assert!(!is_same(Some("~/certs/ca.crt"), None));
        assert!(!is_same(None, Some("~/certs/ca.crt")));
        assert!(!is_same(Some("~/certs/ca.crt"), Some("~/certs/other.crt")));
        assert!(!is_same(
            Some("ssh:root@10.0.0.1:22->/certs/ca.crt"),
            Some("ssh:root@10.0.0.2:22->/certs/ca.crt")
        ));
    }
}
