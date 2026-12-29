use crate::app::FailureSeverity;

/// What [`super::check_api_key`] makes of the `X-Api-Key` headers of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiKeyCheck {
    /// One key, and it is one of the set.
    Right,
    /// No key at all.
    Missing,
    /// A key which is not of the set - or several keys, whatever they are.
    Wrong,
}

impl ApiKeyCheck {
    /// What the refused request is for the IP block-list; `None`: it is not refused.
    ///
    /// A wrong key is a guess. A request with none guesses nothing - it is a client which was not
    /// told of the key, or a page which asks for its pictures - and only many of them count.
    pub fn failure_severity(self) -> Option<FailureSeverity> {
        match self {
            Self::Right => None,
            Self::Missing => Some(FailureSeverity::Soft),
            Self::Wrong => Some(FailureSeverity::Hard),
        }
    }
}
