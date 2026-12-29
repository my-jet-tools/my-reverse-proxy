/// `google_auth:` of an endpoint: the way people sign in to it with Google, by its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointGoogleAuth {
    /// A block of `g_auth` of the settings: see [`crate::google_auth`].
    OfSettings(String),
    /// The settings have no block with this id: it is the one which is set over the encrypted API.
    /// Until it is, the endpoint lets nobody in. See [`crate::google_sessions`].
    OfSecureStore(String),
}

impl EndpointGoogleAuth {
    pub fn id(&self) -> &str {
        match self {
            Self::OfSettings(id) | Self::OfSecureStore(id) => id,
        }
    }
}
