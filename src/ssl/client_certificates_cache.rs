use std::{collections::HashMap, sync::Arc};

use my_ssh::ssh_settings::OverSshConnectionSettings;
use my_tls::crl::CrlRecord;

use crate::tcp_listener::https::ClientCertificateCa;

use crate::configurations::*;

pub struct ClientCertificatesCache {
    data: HashMap<String, Arc<ClientCertificateCa>>,
}

impl ClientCertificatesCache {
    pub fn new() -> Self {
        Self {
            data: HashMap::new(),
        }
    }

    pub fn insert(&mut self, cert_id: SslCertificateIdRef, value: Arc<ClientCertificateCa>) {
        self.data.insert(cert_id.to_string(), value);
    }

    pub fn has_certificate(&self, cert_id: SslCertificateIdRef) -> bool {
        self.data.contains_key(cert_id.as_str())
    }

    pub fn get(&self, cert_id: SslCertificateIdRef) -> Option<Arc<ClientCertificateCa>> {
        self.data.get(cert_id.as_str()).cloned()
    }

    /// Ids of every client CA currently loaded - used to tell which endpoints reference a CA
    /// that has not arrived yet.
    pub fn get_ids(&self) -> Vec<String> {
        self.data.keys().cloned().collect()
    }

    /// Drops the CA loaded under this id. The endpoints requiring it go back to cutting every
    /// TLS connection (fail-closed) until a CA is provided again - which is what makes this a
    /// usable undo for a wrong upload.
    pub fn remove(&mut self, cert_id: SslCertificateIdRef) -> bool {
        self.data.remove(cert_id.as_str()).is_some()
    }

    pub fn get_list_of_crl(&self) -> Vec<(String, OverSshConnectionSettings)> {
        let mut result = Vec::new();

        for (id, itm) in self.data.iter() {
            if let Some(crl_file_source) = itm.crl_file_source.as_ref() {
                result.push((id.to_string(), crl_file_source.clone()));
            }
        }

        result
    }

    /// The revocation list of `list_of` as `file_source` has it now. A ca whose list is of another
    /// source - it was uploaded, or its settings were changed, while the file was read - keeps its
    /// own, and so does one which was replaced by another authority meanwhile.
    pub fn update_crl(
        &mut self,
        id: &str,
        file_source: &OverSshConnectionSettings,
        list_of: &ClientCertificateCa,
        crl: Vec<CrlRecord>,
    ) {
        let Some(ca) = self.data.get_mut(id) else {
            return;
        };

        let is_of_the_source = ca
            .crl_file_source
            .as_ref()
            .is_some_and(|source| source.to_string() == file_source.to_string());

        if is_of_the_source && ca.is_same_authority_as(list_of) {
            *ca = Arc::new(ca.update_crl(crl));
        }
    }
}
