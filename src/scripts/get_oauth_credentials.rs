use crate::{
    oauth::{default_signing_key_file, OAuthContext, SigningKeyFile},
    settings::*,
    settings_compiled::SettingsCompiled,
};

/// Resolves the `oauth:` block an endpoint refers to and makes sure it is loaded
/// into the running configuration, returning the id to store on the endpoint.
pub async fn get_oauth_credentials(
    settings_model: &SettingsCompiled,
    host_settings: &HostSettings,
) -> Result<Option<String>, String> {
    let oauth_id = super::get_from_host_or_templates(
        settings_model,
        host_settings,
        |host_settings| host_settings.endpoint.oauth.as_ref(),
        |templates| templates.oauth.as_ref(),
    )?;

    let Some(oauth_id) = oauth_id else {
        return Ok(None);
    };

    let Some(oauth_settings) = settings_model.oauth.get(oauth_id) else {
        return Err(format!(
            "OAuth settings '{}' are not found. Add an 'oauth:' block with that name",
            oauth_id
        ));
    };

    validate(oauth_id, oauth_settings)?;

    let signing_key = resolve_signing_key(oauth_id, oauth_settings).await?;

    // An unchanged block keeps the context it already has, along with the
    // authorization codes waiting in it.
    if crate::app::APP_CTX
        .current_configuration
        .get(|config| {
            config
                .oauth_credentials
                .is_up_to_date(oauth_id, oauth_settings, &signing_key)
        })
        .await
    {
        return Ok(Some(oauth_id.to_string()));
    }

    let context = OAuthContext::new(oauth_id, oauth_settings, signing_key);

    crate::app::APP_CTX
        .current_configuration
        .write(|config| {
            config
                .oauth_credentials
                .add_or_update(oauth_id.to_string(), context)
        })
        .await;

    Ok(Some(oauth_id.to_string()))
}

/// The least of a `signing_key`: a token is signed with HMAC-SHA256, whose key is no shorter than
/// the hash (RFC 7518 §3.2). A shorter one can be found out from a single token.
const MIN_SIGNING_KEY_LEN: usize = 32;

fn validate(oauth_id: &str, settings: &OAuthSettings) -> Result<(), String> {
    for (field, value) in [
        ("client_id", settings.client_id.as_str()),
        ("client_secret", settings.client_secret.as_str()),
        ("consent_password", settings.consent_password.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(format!(
                "OAuth settings '{}' have an empty '{}'. Claude sends the client id and secret on \
                 every token request and an empty one would match any client",
                oauth_id, field
            ));
        }
    }

    // A blank one is no key: one is generated then.
    let signing_key = settings.signing_key.as_ref().map_or("", |key| key.as_str());
    let signing_key = signing_key.trim();

    if !signing_key.is_empty() && signing_key.len() < MIN_SIGNING_KEY_LEN {
        return Err(format!(
            "OAuth settings '{oauth_id}' have a 'signing_key' shorter than {MIN_SIGNING_KEY_LEN} \
             characters: whoever finds it out makes access tokens of their own. Make one with \
             `openssl rand -base64 32`, or leave 'signing_key' out - the proxy generates a key and \
             keeps it on disk"
        ));
    }

    Ok(())
}

/// The key the stateless tokens are signed with: whatever the settings pin, or
/// one generated once and kept on disk.
///
/// It has to be stable across restarts — tokens carry their own claims and are
/// checked by signature alone, so a new key logs every connector out.
async fn resolve_signing_key(oauth_id: &str, settings: &OAuthSettings) -> Result<Vec<u8>, String> {
    if let Some(signing_key) = settings.signing_key.as_ref().map(|key| key.as_str()) {
        let signing_key = signing_key.trim();

        if !signing_key.is_empty() {
            // Taken as raw bytes rather than decoded: the value is a secret from
            // the settings file (often through a ${variable}), and HMAC accepts a
            // key of any length, so there is nothing to be gained by demanding a
            // particular encoding.
            return Ok(signing_key.as_bytes().to_vec());
        }
    }

    let path = settings
        .signing_key_file
        .clone()
        .unwrap_or_else(|| default_signing_key_file(oauth_id));

    let path = crate::settings::expand_home(path.as_str())?;

    SigningKeyFile::load_or_create(std::path::Path::new(path.as_str())).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(signing_key: &str) -> OAuthSettings {
        my_settings_reader::serde_yaml::from_str(&format!(
            "client_id: claude\nclient_secret: a-secret\nconsent_password: a-password\nsigning_key: '{signing_key}'\n"
        ))
        .unwrap()
    }

    #[test]
    fn a_short_signing_key_is_refused_and_not_told() {
        let key = "0123456789abcdef0123456789abcdef";

        for signing_key in ["", "  ", key] {
            validate("claude", &settings(signing_key)).unwrap();
        }

        for signing_key in ["a-key", &key[1..], &format!("  {}  ", &key[1..])] {
            let err = validate("claude", &settings(signing_key)).unwrap_err();
            assert!(
                err.contains("'claude'") && err.contains("'signing_key'"),
                "{err}"
            );
            assert!(!err.contains(signing_key.trim()), "{err}");
        }
    }
}
