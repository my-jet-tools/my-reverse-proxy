use crate::{
    configurations::SslCertificateIdRef, settings::ClientCertificateCaSettings,
    settings_compiled::SettingsCompiled, tcp_listener::https::ClientCertificateCa,
};

/// Brings a ca which is loaded already in line with its entry of the settings: `ca:` and
/// `revocation_list:` may name other files than the ones it was loaded from.
///
/// A ca which came from its source is read anew when either of them is another one. A ca which was
/// uploaded - or whose entry has no `ca:` any more - is changed by hand, and stays; its revocation
/// list is read anew when `revocation_list:` is another one, unless the list was uploaded too.
///
/// A file which can not be read is an error, and what is loaded stays as it was: the host does not
/// go on with a ca, or with revocations, its settings do not name any more.
pub async fn apply_changed_ca_sources(
    settings_model: &SettingsCompiled,
    configured: &ClientCertificateCaSettings,
    loaded: &ClientCertificateCa,
) -> Result<(), String> {
    let ca_id = SslCertificateIdRef::new(configured.id.as_str());

    let is_same_revocation_list = super::is_same_file_source(
        loaded.crl_file_source.as_ref(),
        configured.get_revocation_list(),
    );

    if let (Some(loaded_from), Some(source)) =
        (loaded.ca_file_source.as_ref(), configured.get_source()?)
    {
        if is_same_revocation_list && super::is_same_file_source(Some(loaded_from), Some(source)) {
            return Ok(());
        }

        super::refresh_ca_from_sources(settings_model, ca_id)
            .await
            .map_err(|err| {
                format!(
                    "The sources of client certificate ca '{}' were changed in the settings, and it can not be loaded from the new ones: {err}",
                    configured.id
                )
            })?;

        println!(
            "Client certificate ca '{}' is loaded anew: its sources were changed in the settings",
            configured.id
        );

        return Ok(());
    }

    if is_same_revocation_list {
        return Ok(());
    }

    if loaded.crl_is_uploaded {
        println!(
            "Client certificate ca '{}' keeps the revocation list which was uploaded with it, and 'revocation_list' of the settings is not read: upload the ca without a list to have it read",
            configured.id
        );
        return Ok(());
    }

    let (crl_list, crl_file_source) = match super::load_revocation_list(configured, loaded).await? {
        Some((crl_list, crl_file_source)) => (crl_list, Some(crl_file_source)),
        None => (Vec::new(), None),
    };

    println!(
        "The revocation list of client certificate ca '{}' was changed in the settings: it has {} serials now",
        configured.id,
        crl_list.len()
    );

    crate::app::APP_CTX
        .ssl_certificates_cache
        .write(move |config| {
            // The one which is there now: it could have been uploaded again while the list was read.
            if let Some(ca) = config.client_ca.get(ca_id) {
                if !ca.crl_is_uploaded {
                    let ca = ca.with_crl(crl_list, crl_file_source, false);
                    config.client_ca.insert(ca_id, ca.into());
                }
            }
        })
        .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{path::PathBuf, sync::Arc};

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    use crate::settings::HostSettings;

    use super::*;

    /// A folder of its own with the files of two authorities and two revocation lists.
    struct Files {
        dir: PathBuf,
    }

    impl Files {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "my-reverse-proxy-ca-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir(&dir).unwrap();

            for cn in ["one", "two"] {
                let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.distinguished_name.push(DnType::CommonName, cn);
                let ca = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
                std::fs::write(dir.join(format!("{cn}.crt")), ca.pem()).unwrap();
            }

            std::fs::write(dir.join("one-serial"), "[5]").unwrap();
            std::fs::write(dir.join("two-serials"), "[5, 6]").unwrap();

            Self { dir }
        }

        fn path(&self, file: &str) -> String {
            self.dir.join(file).to_str().unwrap().to_string()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// What a reload does with an endpoint which requires the ca `id`, whose entry names these
    /// files.
    async fn reload(id: &str, ca: Option<String>, crl: Option<String>) -> Result<(), String> {
        let settings = SettingsCompiled {
            client_certificate_ca: vec![ClientCertificateCaSettings {
                id: id.to_string(),
                ca,
                revocation_list: crl,
                unlimited_expiration: None,
            }],
            ..Default::default()
        };

        let host: HostSettings = my_settings_reader::serde_yaml::from_str(&format!(
            "endpoint:\n  type: https\n  client_certificate_ca: {id}\nlocations: []\n"
        ))
        .unwrap();

        crate::scripts::make_sure_client_ca_exists(&settings, &host)
            .await
            .map(|_| ())
    }

    async fn loaded(id: &str) -> Arc<ClientCertificateCa> {
        crate::app::APP_CTX
            .ssl_certificates_cache
            .read(|cache| cache.client_ca.get(SslCertificateIdRef::new(id)))
            .await
            .unwrap()
    }

    async fn upload(id: &str, ca: ClientCertificateCa) {
        crate::app::APP_CTX
            .ssl_certificates_cache
            .write(|cache| {
                cache
                    .client_ca
                    .insert(SslCertificateIdRef::new(id), Arc::new(ca))
            })
            .await;
    }

    fn unique_id() -> String {
        format!("ca-{}", uuid::Uuid::new_v4().simple())
    }

    /// The clients an endpoint takes are the ones of the ca its settings name now, less the ones
    /// revoked by the list they name now.
    #[tokio::test]
    async fn a_reload_loads_a_ca_whose_sources_were_changed() {
        let files = Files::new();
        let id = unique_id();

        for (ca, crl, serials) in [
            ("one.crt", None, 0),
            ("two.crt", None, 0),
            ("two.crt", Some("one-serial"), 1),
            ("two.crt", Some("two-serials"), 2),
            ("one.crt", Some("two-serials"), 2),
            ("one.crt", None, 0),
        ] {
            reload(&id, Some(files.path(ca)), crl.map(|crl| files.path(crl)))
                .await
                .unwrap();

            let loaded = loaded(&id).await;
            assert_eq!(format!("{}.crt", loaded.get_cn()), ca);
            assert_eq!(loaded.crl_list.len(), serials, "{ca}, {crl:?}");
        }

        // Nothing is read when the entry names what is loaded.
        let before = loaded(&id).await;
        reload(&id, Some(files.path("one.crt")), None)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&before, &loaded(&id).await));
    }

    /// The host does not go on with the ca, or with the revocations, its settings do not name any
    /// more: the reload tells about the file.
    #[tokio::test]
    async fn a_changed_source_which_can_not_be_read_is_an_error() {
        let files = Files::new();
        let id = unique_id();

        reload(&id, Some(files.path("one.crt")), None)
            .await
            .unwrap();
        let before = loaded(&id).await;

        for (ca, crl) in [
            ("no-such.crt", None),
            ("one-serial", None),
            ("one.crt", Some("no-such-list")),
            ("one.crt", Some("one.crt")),
        ] {
            let err = reload(&id, Some(files.path(ca)), crl.map(|crl| files.path(crl)))
                .await
                .unwrap_err();

            assert!(err.contains(&id), "{err}");
            assert!(Arc::ptr_eq(&before, &loaded(&id).await), "{ca}, {crl:?}");
        }
    }

    /// An uploaded ca stays, whatever `ca:` says; the revocation list its settings name is the one
    /// it goes by, unless a list was uploaded too.
    #[tokio::test]
    async fn an_uploaded_ca_stays_and_follows_the_revocation_list_of_its_settings() {
        let files = Files::new();
        let id = unique_id();

        let ca = |name: &str| {
            let pem = std::fs::read(files.path(name)).unwrap();
            ClientCertificateCa::from_bytes(&pem, None).unwrap()
        };

        upload(&id, ca("one.crt")).await;

        for (crl, serials) in [
            (Some("one-serial"), 1),
            (Some("two-serials"), 2),
            (Some("two-serials"), 2),
            (None, 0),
        ] {
            for source in [None, Some("two.crt")] {
                reload(
                    &id,
                    source.map(|ca| files.path(ca)),
                    crl.map(|crl| files.path(crl)),
                )
                .await
                .unwrap();

                let loaded = loaded(&id).await;
                assert_eq!(loaded.get_cn(), "one");
                assert_eq!(loaded.crl_list.len(), serials, "{crl:?}");
            }
        }

        let uploaded = ca("one.crt");
        let serials = uploaded.read_revocation_list(b"[1, 2, 3]").unwrap();
        upload(&id, uploaded.with_crl(serials, None, true)).await;
        reload(&id, None, Some(files.path("one-serial")))
            .await
            .unwrap();
        assert_eq!(loaded(&id).await.crl_list.len(), 3);
    }

    /// The timer writes what it read of a source to the ca whose list is of that source: the
    /// settings could have been changed, or the ca uploaded, while the file was read.
    #[tokio::test]
    async fn the_timer_writes_a_list_to_the_ca_which_is_of_its_source() {
        let files = Files::new();
        let id = unique_id();

        reload(
            &id,
            Some(files.path("one.crt")),
            Some(files.path("one-serial")),
        )
        .await
        .unwrap();

        let source = |file: &str| {
            my_ssh::ssh_settings::OverSshConnectionSettings::try_parse(&files.path(file)).unwrap()
        };

        crate::scripts::update_crl(&id, &source("two-serials")).await;
        assert_eq!(loaded(&id).await.crl_list.len(), 1);

        std::fs::write(files.path("one-serial"), "[5, 6, 7]").unwrap();
        crate::scripts::update_crl(&id, &source("one-serial")).await;
        assert_eq!(loaded(&id).await.crl_list.len(), 3);
    }
}
