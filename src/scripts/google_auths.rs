use crate::{
    app::APP_CTX,
    secure::{GoogleAuthInput, SecureStoreError, StoredGoogleAuth},
    settings_compiled::SettingsCompiled,
};

/// Keeps a way to sign in with Google in the secure store - in place of the one of its id. The
/// endpoints which name it let people in by it from the next request on.
pub async fn set_google_auth(input: GoogleAuthInput) -> Result<StoredGoogleAuth, SecureStoreError> {
    let google_auth = input.check().map_err(SecureStoreError::Invalid)?;

    check_is_not_of_settings(&google_auth.id, APP_CTX.applied_settings.load().as_deref())?;

    APP_CTX.secure.set_google_auth(google_auth.clone()).await?;

    Ok(google_auth)
}

/// Removes the way `id` to sign in from the store: its sessions are over, and the endpoints which
/// name it let nobody in. `false`: there was no such way.
pub async fn delete_google_auth(id: &str) -> Result<bool, SecureStoreError> {
    APP_CTX.secure.delete_google_auth(id.trim()).await
}

/// The endpoints which name a block of the settings are served by that block: what is kept under
/// its id would be looked at by nobody.
fn check_is_not_of_settings(
    id: &str,
    settings: Option<&SettingsCompiled>,
) -> Result<(), SecureStoreError> {
    if settings.is_some_and(|settings| settings.g_auth.contains_key(id)) {
        return Err(SecureStoreError::Conflict(format!(
            "The settings have a block '{id}' in g_auth, and the endpoints which name it are served by that one: take another id"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_of_the_settings_is_taken() {
        let settings = SettingsCompiled::compile_for_tests(
            "g_auth:\n  office:\n    client_id: id\n    client_secret: secret\n    whitelisted_domains: example.com\n",
        );

        let refused = check_is_not_of_settings("office", Some(&settings)).unwrap_err();
        assert!(
            matches!(refused, SecureStoreError::Conflict(_)),
            "{refused:?}"
        );

        assert_eq!(check_is_not_of_settings("jetdev", Some(&settings)), Ok(()));
        // The proxy has no settings yet.
        assert_eq!(check_is_not_of_settings("office", None), Ok(()));
    }
}
