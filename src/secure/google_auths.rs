use std::{net::IpAddr, sync::Arc};

use ahash::{AHashMap, AHashSet};
use arc_swap::ArcSwap;
use serde::Deserialize;

use super::{StoredGoogleAuth, StoredWhitelistedPerson};
use crate::{
    configurations::IpListUsers,
    google_sessions::SessionTimes,
    types::{check_email, is_domain, Email, ProtectedString},
};

/// What the id of every OAuth client of Google ends with.
const GOOGLE_CLIENT_ID_END: &str = ".apps.googleusercontent.com";

/// Anybody can have an account there: as a domain it would let everybody in.
const DOMAINS_OF_EVERYBODY: [&str; 2] = ["gmail.com", "googlemail.com"];

/// A year, in minutes.
const LONGEST_EXPIRATION: u32 = 365 * 24 * 60;

/// A way to sign in with Google as a call of the encrypted API or of MCP sets it.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleAuthInput {
    /// What `google_auth:` of an endpoint names.
    pub id: String,
    /// The OAuth client of Google.
    pub client_id: String,
    /// Nothing - the one which is kept stays.
    pub client_secret: Option<String>,
    /// The accounts which are let in.
    #[serde(default)]
    pub emails: Vec<String>,
    /// The domains every account of is let in.
    #[serde(default)]
    pub domains: Vec<String>,
    /// In minutes.
    pub same_ip_session_expiration: u32,
    /// In minutes; 0 - a session is of the addresses the person signs in from alone.
    pub other_ip_session_expiration: u32,
    #[serde(default)]
    pub whitelist: Vec<WhitelistedPersonInput>,
    /// The id of an ip list: whoever comes from an address which it says to be of a user is that
    /// user, with no sign-in.
    pub ip_white_list: Option<String>,
}

/// Whoever comes from `ip` is `email`, with no sign-in.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhitelistedPersonInput {
    pub email: String,
    pub ip: String,
}

impl GoogleAuthInput {
    /// What the store keeps, or why the call is refused. The secret is empty when the call gives
    /// none: the one which is kept takes its place where the store is written.
    pub fn check(self) -> Result<StoredGoogleAuth, String> {
        let id = check_google_auth_id(&self.id)?.to_string();
        let client_id = check_client_id(&self.client_id)?.to_string();

        let client_secret = match self.client_secret {
            None => String::new(),
            Some(secret) if secret.trim().is_empty() => {
                return Err(
                    "client_secret is empty: leave it out to keep the one there is".to_string(),
                )
            }
            Some(secret) => secret.trim().to_string(),
        };

        let emails = checked_list("emails", self.emails, check_email)?;
        let domains = checked_list("domains", self.domains, check_domain)?;
        let whitelist = check_whitelist(self.whitelist)?;
        // Whether there is such a list now is not asked: a url gives it at any time later.
        let ip_white_list = self
            .ip_white_list
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty());

        if emails.is_empty()
            && domains.is_empty()
            && whitelist.is_empty()
            && ip_white_list.is_none()
        {
            return Err(
                "emails, domains, whitelist and ip_white_list are all empty: nobody would be let in"
                    .to_string(),
            );
        }

        if self.same_ip_session_expiration == 0 {
            return Err(
                "same_ip_session_expiration is 0: a sign-in would be over at once".to_string(),
            );
        }

        for (name, minutes) in [
            (
                "same_ip_session_expiration",
                self.same_ip_session_expiration,
            ),
            (
                "other_ip_session_expiration",
                self.other_ip_session_expiration,
            ),
        ] {
            if minutes > LONGEST_EXPIRATION {
                return Err(format!(
                    "{name} is in minutes, and {minutes} is more than a year ({LONGEST_EXPIRATION})"
                ));
            }
        }

        Ok(StoredGoogleAuth {
            id,
            client_id,
            client_secret,
            emails,
            domains,
            same_ip_session_expiration: self.same_ip_session_expiration,
            other_ip_session_expiration: self.other_ip_session_expiration,
            whitelist,
            ip_white_list,
        })
    }
}

/// The id of a way to sign in: what `google_auth:` of an endpoint names. Up to 64 letters, digits,
/// `-`, `_` and `.`; whitespace around it is not part of it.
pub fn check_google_auth_id(id: &str) -> Result<&str, String> {
    let id = id.trim();

    if id.is_empty() {
        return Err("id is empty".to_string());
    }

    if id.len() > 64 {
        return Err("id is longer than 64 characters".to_string());
    }

    let fits = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');

    if !id.chars().all(fits) {
        return Err(
            "id may only have letters, digits, '-', '_' and '.' in it: an endpoint names it as google_auth: <id>"
                .to_string(),
        );
    }

    Ok(id)
}

/// The browser of anybody who signs in is sent to Google with it: a secret given in its place
/// would be shown to everybody, so the error does not quote it.
fn check_client_id(client_id: &str) -> Result<&str, String> {
    let client_id = client_id.trim();

    let fits = client_id
        .strip_suffix(GOOGLE_CLIENT_ID_END)
        .is_some_and(|start| {
            !start.is_empty()
                && start
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        });

    if !fits {
        return Err(format!(
            "client_id is not the id of an OAuth client of Google: it ends with {GOOGLE_CLIENT_ID_END}"
        ));
    }

    Ok(client_id)
}

/// Each entry of the list `name` once, as `check` leaves it.
fn checked_list(
    name: &str,
    entries: Vec<String>,
    check: impl Fn(&str) -> Result<String, String>,
) -> Result<Vec<String>, String> {
    let mut result: Vec<String> = Vec::with_capacity(entries.len());

    for entry in entries {
        let entry = check(&entry).map_err(|err| format!("{name}: {err}"))?;

        if !result.contains(&entry) {
            result.push(entry);
        }
    }

    Ok(result)
}

fn check_domain(domain: &str) -> Result<String, String> {
    let domain = domain.trim();

    if !is_domain(domain) {
        return Err(format!(
            "'{domain}' is not a domain: it is written as example.com"
        ));
    }

    let domain = domain.to_ascii_lowercase();

    if DOMAINS_OF_EVERYBODY.contains(&domain.as_str()) {
        return Err(format!(
            "anybody can have an account of {domain}: name the people in emails"
        ));
    }

    Ok(domain)
}

/// Every entry is one address of one person: an address which is given to two of them would be of
/// neither.
fn check_whitelist(
    entries: Vec<WhitelistedPersonInput>,
) -> Result<Vec<StoredWhitelistedPerson>, String> {
    let mut result: Vec<StoredWhitelistedPerson> = Vec::with_capacity(entries.len());

    for WhitelistedPersonInput { email, ip } in entries {
        let email = check_email(&email).map_err(|err| format!("whitelist: {err}"))?;

        let ip = ip.trim();
        let address: IpAddr = ip
            .parse()
            .map_err(|_| format!("whitelist: '{ip}' is not one IP address"))?;
        let address = address.to_canonical();

        if address.is_unspecified() || address.is_multicast() {
            return Err(format!("whitelist: {address} is the address of no client"));
        }

        if crate::google_sessions::is_anthropic(address) {
            return Err(format!(
                "whitelist: {address} is an address of Anthropic: claude.ai comes from there for all of its users, and every one of them would be let in as {email}"
            ));
        }

        let ip = address.to_string();

        match result.iter().find(|entry| entry.ip == ip) {
            None => result.push(StoredWhitelistedPerson { email, ip }),
            Some(entry) if entry.email == email => {}
            Some(entry) => {
                return Err(format!(
                    "whitelist: {ip} is given to both {} and {email}: whoever comes from an address is one person",
                    entry.email
                ))
            }
        }
    }

    Ok(result)
}

/// A way to sign in with Google, ready for the requests.
pub struct GoogleAuth {
    pub id: String,
    pub client_id: String,
    pub client_secret: ProtectedString,
    pub times: SessionTimes,
    emails: AHashSet<String>,
    domains: AHashSet<String>,
    whitelist: AHashMap<IpAddr, Email>,
    /// The id of the ip list whose users are let in from their addresses.
    ip_white_list: Option<String>,
}

/// Whoever comes from `ip` is `user`, with no sign-in.
pub struct PersonAtIp<'s> {
    pub ip: IpAddr,
    pub user: Email,
    /// The ip list which says so. `None`: the whitelist of the way to sign in.
    pub ip_list: Option<&'s str>,
}

impl GoogleAuth {
    /// An error: what is kept is not what was checked.
    pub fn of_stored(stored: &StoredGoogleAuth) -> Result<Self, String> {
        let whitelist = stored
            .whitelist
            .iter()
            .map(|entry| {
                let ip: IpAddr = entry
                    .ip
                    .parse()
                    .map_err(|_| format!("'{}' of its whitelist is not an IP address", entry.ip))?;

                Ok((ip, Email::new(entry.email.clone())))
            })
            .collect::<Result<_, String>>()?;

        Ok(Self {
            id: stored.id.clone(),
            client_id: stored.client_id.clone(),
            client_secret: stored.client_secret.as_str().into(),
            times: SessionTimes::of_minutes(
                stored.same_ip_session_expiration,
                stored.other_ip_session_expiration,
            ),
            emails: stored.emails.iter().cloned().collect(),
            domains: stored.domains.iter().cloned().collect(),
            whitelist,
            ip_white_list: stored.ip_white_list.clone(),
        })
    }

    /// Whether the account `email` - in lowercase - may sign in.
    pub fn lets_in(&self, email: &str) -> bool {
        if self.emails.contains(email) {
            return true;
        }

        match email.rsplit_once('@') {
            Some((_, domain)) => self.domains.contains(domain),
            None => false,
        }
    }

    /// Who comes from `ip` with no sign-in: by the whitelist, or else by the ip list this way to
    /// sign in takes.
    pub fn person_at(&self, ip: IpAddr, ip_list_users: &IpListUsers) -> Option<Email> {
        let ip = ip.to_canonical();

        if let Some(email) = self.whitelist.get(&ip) {
            return Some(email.clone());
        }

        ip_list_users.person_at(self.ip_white_list.as_deref()?, ip)
    }

    /// Every address [`Self::person_at`] tells the person of.
    pub fn people(&self, ip_list_users: &IpListUsers) -> Vec<PersonAtIp<'_>> {
        let mut result: Vec<_> = self
            .whitelist
            .iter()
            .map(|(ip, user)| PersonAtIp {
                ip: *ip,
                user: user.clone(),
                ip_list: None,
            })
            .collect();

        let Some(id) = self.ip_white_list.as_deref() else {
            return result;
        };

        for (ip, user) in ip_list_users.people_of(id) {
            let ip = IpAddr::V4(ip);

            if !self.whitelist.contains_key(&ip) {
                result.push(PersonAtIp {
                    ip,
                    user,
                    ip_list: Some(id),
                });
            }
        }

        result
    }
}

/// The ways to sign in with Google of the secure store, by their ids: none before initialize.
/// Looked at by every request of an endpoint which names one.
pub struct GoogleAuths {
    items: ArcSwap<AHashMap<String, Arc<GoogleAuth>>>,
}

impl GoogleAuths {
    pub fn new() -> Self {
        Self {
            items: ArcSwap::from_pointee(AHashMap::new()),
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<GoogleAuth>> {
        self.items.load().get(id).cloned()
    }

    pub fn all(&self) -> Vec<Arc<GoogleAuth>> {
        self.items.load().values().cloned().collect()
    }

    pub(super) fn set_all(&self, items: Vec<GoogleAuth>) {
        self.items.store(Arc::new(
            items
                .into_iter()
                .map(|item| (item.id.clone(), Arc::new(item)))
                .collect(),
        ));
    }

    /// Next to the ones other tests have here.
    #[cfg(test)]
    pub fn add_for_tests(&self, stored: &StoredGoogleAuth) -> Arc<GoogleAuth> {
        let item = Arc::new(GoogleAuth::of_stored(stored).unwrap());

        self.items.rcu(|items| {
            let mut items = AHashMap::clone(items);
            items.insert(item.id.clone(), item.clone());
            items
        });

        item
    }

    #[cfg(test)]
    pub fn remove_for_tests(&self, id: &str) {
        self.items.rcu(|items| {
            let mut items = AHashMap::clone(items);
            items.remove(id);
            items
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whitelisted(email: &str, ip: &str) -> WhitelistedPersonInput {
        WhitelistedPersonInput {
            email: email.to_string(),
            ip: ip.to_string(),
        }
    }

    fn input() -> GoogleAuthInput {
        GoogleAuthInput {
            id: " office ".to_string(),
            client_id: "123-abc.apps.googleusercontent.com".to_string(),
            client_secret: Some(" GOCSPX-secret ".to_string()),
            emails: vec![" Ivan@Gmail.com ".to_string(), "ivan@gmail.com".to_string()],
            domains: vec!["Example.com".to_string()],
            same_ip_session_expiration: 10080,
            other_ip_session_expiration: 1440,
            whitelist: vec![whitelisted("Ivan@gmail.com", " ::ffff:203.0.113.5 ")],
            ip_white_list: None,
        }
    }

    fn person_at(google_auth: &GoogleAuth, lists: &IpListUsers, ip: &str) -> Option<String> {
        google_auth
            .person_at(ip.parse().unwrap(), lists)
            .map(|user| user.as_str().to_string())
    }

    fn refusal(change: impl Fn(&mut GoogleAuthInput)) -> String {
        let mut input = input();
        change(&mut input);
        input.check().expect_err("it is taken")
    }

    #[test]
    fn what_a_call_gives_is_kept_in_the_way_it_is_compared() {
        let stored = input().check().unwrap();

        assert_eq!(stored.id, "office");
        assert_eq!(stored.client_secret, "GOCSPX-secret");
        assert_eq!(stored.emails, ["ivan@gmail.com"]);
        assert_eq!(stored.domains, ["example.com"]);
        assert_eq!(
            stored.whitelist,
            [StoredWhitelistedPerson {
                email: "ivan@gmail.com".to_string(),
                ip: "203.0.113.5".to_string()
            }]
        );

        let google_auth = GoogleAuth::of_stored(&stored).unwrap();

        for email in ["ivan@gmail.com", "anybody@example.com"] {
            assert!(google_auth.lets_in(email), "{email}");
        }

        for email in [
            "petr@gmail.com",
            "ivan@example.com.evil.com",
            "ivan@sub.example.com",
            "example.com",
            "",
        ] {
            assert!(!google_auth.lets_in(email), "{email}");
        }

        for ip in ["203.0.113.5", "::ffff:203.0.113.5"] {
            assert_eq!(
                person_at(&google_auth, &IpListUsers::new(), ip).as_deref(),
                Some("ivan@gmail.com"),
                "{ip}"
            );
        }
        assert_eq!(
            person_at(&google_auth, &IpListUsers::new(), "203.0.113.6"),
            None
        );
    }

    /// The addresses of the list are of whom it says, and the whitelist goes before it.
    #[test]
    fn whose_an_address_is_may_be_said_by_an_ip_list() {
        let lists = IpListUsers::new();
        lists.add_for_tests(
            "office",
            &["10.0.0.1:petr", "10.0.0.2", "203.0.113.5:petr@example.com"],
        );
        lists.add_for_tests("home", &["10.0.0.3:petr"]);

        let with_list = |id: Option<&str>| {
            let stored = GoogleAuthInput {
                ip_white_list: id.map(|id| id.to_string()),
                ..input()
            }
            .check()
            .unwrap();

            GoogleAuth::of_stored(&stored).unwrap()
        };

        let people = |google_auth: &GoogleAuth| {
            let mut result: Vec<String> = google_auth
                .people(&lists)
                .into_iter()
                .map(|person| {
                    // Each is let in as who is told.
                    assert_eq!(
                        person_at(google_auth, &lists, &person.ip.to_string()).as_deref(),
                        Some(person.user.as_str())
                    );

                    format!(
                        "{} {} {:?}",
                        person.ip,
                        person.user.as_str(),
                        person.ip_list
                    )
                })
                .collect();
            result.sort();
            result
        };

        const OF_THE_WHITELIST: &str = "203.0.113.5 ivan@gmail.com None";

        let google_auth = with_list(Some(" office "));
        assert_eq!(
            people(&google_auth),
            ["10.0.0.1 petr Some(\"office\")", OF_THE_WHITELIST]
        );
        for ip in ["10.0.0.2", "10.0.0.3"] {
            assert_eq!(person_at(&google_auth, &lists, ip), None, "{ip}");
        }

        // None is taken, or one which is not there.
        for id in [None, Some(" "), Some("vpn")] {
            let google_auth = with_list(id);
            assert_eq!(people(&google_auth), [OF_THE_WHITELIST], "{id:?}");
            assert_eq!(person_at(&google_auth, &lists, "10.0.0.1"), None, "{id:?}");
        }
    }

    #[test]
    fn a_call_without_the_secret_says_so_and_an_empty_one_is_refused() {
        let without = GoogleAuthInput {
            client_secret: None,
            ..input()
        };
        assert_eq!(without.check().unwrap().client_secret, "");

        let refused = refusal(|input| input.client_secret = Some("  ".to_string()));
        assert!(refused.starts_with("client_secret is empty"), "{refused}");
    }

    /// The id is public, and the secret is not: put one in place of the other, neither is told.
    #[test]
    fn a_secret_in_place_of_the_client_id_is_refused_and_not_quoted() {
        for client_id in [
            "GOCSPX-secret",
            "",
            ".apps.googleusercontent.com",
            "a b.apps.googleusercontent.com",
        ] {
            let refused = refusal(|input| input.client_id = client_id.to_string());
            assert!(refused.starts_with("client_id is not"), "{refused}");
            assert!(!refused.contains("GOCSPX"), "{refused}");
        }
    }

    #[test]
    fn what_is_no_email_and_no_domain_is_refused() {
        for email in [
            "",
            "ivan",
            "@gmail.com",
            "ivan@",
            "ivan@gmail",
            "ivan@@gmail.com",
            "ivan petrov@gmail.com",
            "ivan@gmail.com,petr@gmail.com",
            "ivan\r\n@gmail.com",
            "иван@gmail.com",
            "ivan@gmail..com",
        ] {
            let refused = refusal(|input| input.emails = vec![email.to_string()]);
            assert!(refused.starts_with("emails: "), "{email}: {refused}");

            let refused = refusal(|input| input.whitelist = vec![whitelisted(email, "10.0.0.1")]);
            assert!(refused.starts_with("whitelist: "), "{email}: {refused}");
        }

        for domain in [
            "",
            "*",
            "com",
            "@example.com",
            "a.com;b.com",
            ".example.com",
        ] {
            let refused = refusal(|input| input.domains = vec![domain.to_string()]);
            assert!(refused.contains("is not a domain"), "{domain}: {refused}");
        }

        // Everybody has an account there.
        for domain in ["gmail.com", "GMAIL.com", "googlemail.com"] {
            let refused = refusal(|input| input.domains = vec![domain.to_string()]);
            assert!(refused.contains("anybody can have an account"), "{refused}");
        }
    }

    #[test]
    fn an_address_of_the_whitelist_is_one_and_of_one_person() {
        for ip in ["", "10.0.0.0/24", "10.0.0.1-10.0.0.9", "*", "example.com"] {
            let refused = refusal(|input| input.whitelist = vec![whitelisted("a@b.com", ip)]);
            assert!(refused.contains("is not one IP address"), "{ip}: {refused}");
        }

        for ip in ["0.0.0.0", "::", "224.0.0.1"] {
            let refused = refusal(|input| input.whitelist = vec![whitelisted("a@b.com", ip)]);
            assert!(refused.contains("of no client"), "{ip}: {refused}");
        }

        // claude.ai comes from there for everybody.
        for ip in ["160.79.104.1", "153.61.216.9", "::ffff:160.79.104.1"] {
            let refused = refusal(|input| input.whitelist = vec![whitelisted("a@b.com", ip)]);
            assert!(refused.contains("address of Anthropic"), "{ip}: {refused}");
        }

        let of_two = refusal(|input| {
            input.whitelist = vec![
                whitelisted("a@b.com", "10.0.0.1"),
                whitelisted("c@d.com", "::ffff:10.0.0.1"),
            ]
        });
        assert!(of_two.contains("both a@b.com and c@d.com"), "{of_two}");

        let one_with_two = GoogleAuthInput {
            whitelist: vec![
                whitelisted("a@b.com", "10.0.0.1"),
                whitelisted("a@b.com", "10.0.0.2"),
                whitelisted("A@b.com", "10.0.0.2"),
            ],
            ..input()
        };
        assert_eq!(one_with_two.check().unwrap().whitelist.len(), 2);
    }

    #[test]
    fn a_way_in_for_nobody_is_refused() {
        let refused = refusal(|input| {
            input.emails.clear();
            input.domains.clear();
            input.whitelist.clear();
        });
        assert!(refused.contains("nobody would be let in"), "{refused}");

        // Only the people of the whitelist, or of an ip list: nobody signs in.
        let whitelist_alone = GoogleAuthInput {
            emails: Vec::new(),
            domains: Vec::new(),
            ..input()
        };
        assert!(whitelist_alone.check().is_ok());

        let ip_list_alone = GoogleAuthInput {
            emails: Vec::new(),
            domains: Vec::new(),
            whitelist: Vec::new(),
            ip_white_list: Some("office".to_string()),
            ..input()
        };
        assert!(ip_list_alone.check().is_ok());
    }

    #[test]
    fn the_expirations_are_minutes_up_to_a_year() {
        let refused = refusal(|input| input.same_ip_session_expiration = 0);
        assert!(
            refused.starts_with("same_ip_session_expiration"),
            "{refused}"
        );

        for change in [
            |input: &mut GoogleAuthInput| input.same_ip_session_expiration = 525_601,
            |input: &mut GoogleAuthInput| input.other_ip_session_expiration = 525_601,
        ] {
            let refused = refusal(change);
            assert!(refused.contains("more than a year"), "{refused}");
        }

        let only_where_signed_in = GoogleAuthInput {
            same_ip_session_expiration: 525_600,
            other_ip_session_expiration: 0,
            ..input()
        };
        assert!(only_where_signed_in.check().is_ok());
    }

    #[test]
    fn an_id_an_endpoint_can_not_name_is_refused() {
        for id in ["", " ", "of fice", "a/b", "офис", &"a".repeat(65)] {
            let refused = refusal(|input| input.id = id.to_string());
            assert!(refused.starts_with("id "), "{id}: {refused}");
        }
    }

    #[test]
    fn the_fields_are_the_ones_of_the_call_and_no_other() {
        let parsed: GoogleAuthInput = serde_json::from_str(
            r#"{
                "id": "office",
                "client_id": "1.apps.googleusercontent.com",
                "client_secret": "secret",
                "emails": ["ivan@gmail.com"],
                "domains": ["example.com"],
                "same_ip_session_expiration": 10080,
                "other_ip_session_expiration": 1440,
                "whitelist": [{"email": "ivan@gmail.com", "ip": "203.0.113.5"}]
            }"#,
        )
        .unwrap();
        parsed.check().unwrap();

        for body in [
            // A misspelled one would be a list which lets nobody in, and nobody told.
            r#"{"id": "a", "client_id": "b", "same_ip_session_expiration": 1, "other_ip_session_expiration": 1, "email": ["ivan@gmail.com"]}"#,
            r#"{"id": "a", "client_id": "b", "same_ip_session_expiration": 1}"#,
            r#"{"id": "a", "client_id": "b", "same_ip_session_expiration": -1, "other_ip_session_expiration": 1}"#,
        ] {
            assert!(
                serde_json::from_str::<GoogleAuthInput>(body).is_err(),
                "{body}"
            );
        }
    }
}
