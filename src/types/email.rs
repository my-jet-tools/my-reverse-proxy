/// Who a person is told to be: the email of their account - or their name, when that is what an ip
/// list has for their address (see [`super::WhitelistedIp`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Email(String);

impl Email {
    pub fn new(data: String) -> Self {
        Self(data)
    }

    pub fn get_domain(&self) -> Option<&str> {
        let index = self.0.find('@')?;

        Some(&self.0[index + 1..])
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An email as it is compared and as the upstream is told of it: in lowercase.
pub fn check_email(email: &str) -> Result<String, String> {
    let email = email.trim();
    let refused = || format!("'{email}' is not an email");

    let (name, domain) = email.split_once('@').ok_or_else(refused)?;

    // It goes to the upstream in a header.
    let fits = |byte: u8| byte.is_ascii_graphic() && !b"\"(),:;<>@[\\]".contains(&byte);

    if name.is_empty() || !name.bytes().all(fits) || email.len() > 254 {
        return Err(refused());
    }

    is_domain(domain)
        .then(|| email.to_ascii_lowercase())
        .ok_or_else(refused)
}

/// `example.com`: at least two labels of letters, digits and `-`.
pub fn is_domain(domain: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };

    domain.contains('.') && domain.split('.').all(is_label)
}
