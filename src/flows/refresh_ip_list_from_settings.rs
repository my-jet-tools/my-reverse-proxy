use std::sync::Arc;

use crate::{app::APP_CTX, settings_compiled::SettingsCompiled};

/// Takes the ip list `ip_list` from the settings files as they are now: whom it lets in, and whose
/// its addresses are. Nothing else of the files is applied.
pub async fn refresh_ip_list_from_settings(ip_list: &str) -> Result<(), String> {
    let _apply_lock = APP_CTX.settings_apply_lock.lock().await;

    let fresh = SettingsCompiled::load_settings().await?;

    let Some(applied) = APP_CTX.applied_settings.load_full() else {
        return crate::scripts::refresh_ip_list_from_settings(&fresh, ip_list).await;
    };

    // It is kept with the settings applied too: what the urls of `real_time_configurations` give is
    // put next to them at every change, and would bring the list back as it was.
    let mut after = applied.as_ref().clone();
    after.take_ip_white_list_from(&fresh, ip_list);

    crate::scripts::refresh_ip_list_from_settings(&after, ip_list).await?;
    APP_CTX.ip_list_users.publish(&after);

    APP_CTX.applied_settings.store(Some(Arc::new(after)));

    Ok(())
}
