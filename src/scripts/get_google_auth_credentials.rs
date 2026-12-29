use crate::{
    configurations::{EndpointGoogleAuth, GoogleAuthCredentials},
    settings::*,
    settings_compiled::SettingsCompiled,
};

/// Resolves `google_auth:` of an endpoint. When it is a `g_auth:` block of the settings, makes sure
/// the running configuration has the block as the settings have it now. When it is not, it is one
/// which is set over the encrypted API: whether it is there now or not, the endpoint is served by
/// it.
pub async fn get_google_auth_credentials(
    settings_model: &SettingsCompiled,
    host_settings: &HostSettings,
) -> Result<Option<EndpointGoogleAuth>, String> {
    let google_auth_id = super::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.google_auth.as_ref(),
        |templates| templates.google_auth.as_ref(),
    )?;

    let Some(google_auth_id) = google_auth_id else {
        return Ok(None);
    };

    let Some(settings) = settings_model.g_auth.get(google_auth_id) else {
        return Ok(Some(EndpointGoogleAuth::OfSecureStore(
            google_auth_id.to_string(),
        )));
    };

    let credentials = GoogleAuthCredentials {
        client_id: settings.client_id.to_string(),
        client_secret: settings.client_secret.clone(),
        whitelisted_domains: settings.whitelisted_domains.clone(),
    };

    let is_up_to_date = crate::app::APP_CTX
        .current_configuration
        .get(|config| {
            config
                .google_auth_credentials
                .is_up_to_date(google_auth_id, &credentials)
        })
        .await;

    if !is_up_to_date {
        crate::app::APP_CTX
            .current_configuration
            .write(|config| {
                config
                    .google_auth_credentials
                    .add_or_update(google_auth_id.to_string(), credentials)
            })
            .await;
    }

    Ok(Some(EndpointGoogleAuth::OfSettings(
        google_auth_id.to_string(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(client_secret: &str, whitelisted_domains: &str) -> SettingsCompiled {
        let mut result = SettingsCompiled::default();
        result.g_auth.insert(
            "reloaded".to_string(),
            GoogleAuthSettings {
                client_id: "id".to_string(),
                client_secret: client_secret.into(),
                whitelisted_domains: whitelisted_domains.to_string(),
            },
        );
        result
    }

    fn host() -> HostSettings {
        my_settings_reader::serde_yaml::from_str(
            "endpoint:\n  type: https\n  google_auth: reloaded\nlocations: []\n",
        )
        .unwrap()
    }

    async fn live() -> std::sync::Arc<GoogleAuthCredentials> {
        crate::app::APP_CTX
            .current_configuration
            .get(|config| config.google_auth_credentials.get("reloaded"))
            .await
            .unwrap()
    }

    /// Whom the login lets in is what the settings say now: a reload takes a domain away, and a
    /// secret which was changed.
    #[tokio::test]
    async fn a_reload_applies_a_changed_block() {
        let host = host();

        for (client_secret, whitelisted_domains) in [
            ("first", "one.example.com;two.example.com"),
            ("first", "one.example.com"),
            ("second", "one.example.com"),
        ] {
            get_google_auth_credentials(&settings(client_secret, whitelisted_domains), &host)
                .await
                .unwrap();

            let live = live().await;
            assert_eq!(live.whitelisted_domains, whitelisted_domains);
            assert_eq!(live.client_secret, client_secret);
        }

        let before = live().await;
        get_google_auth_credentials(&settings("second", "one.example.com"), &host)
            .await
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&before, &live().await));

        // One the settings have no more is not served from what was loaded before.
        assert_eq!(
            get_google_auth_credentials(&SettingsCompiled::default(), &host).await,
            Ok(Some(EndpointGoogleAuth::OfSecureStore(
                "reloaded".to_string()
            )))
        );
    }
}
