use std::{
    collections::hash_map::Entry,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use ahash::AHashMap;
use arc_swap::ArcSwap;

use crate::{
    google_sessions::is_anthropic,
    settings_compiled::SettingsCompiled,
    types::{Email, WhitelistedIp},
};

/// Whose the addresses of the ip lists are, by the ids of the lists: an entry may say it,
/// `203.0.113.7:ivan@example.com`. A way to sign in with Google which takes a list
/// (`ip_white_list`) lets whoever comes from there in as this user. Read with no lock by every
/// request of its endpoints; replaced as a whole when the settings or the answer of a url change.
pub struct IpListUsers {
    lists: ArcSwap<AHashMap<String, UsersOfList>>,
}

type UsersOfList = AHashMap<Ipv4Addr, Email>;

impl IpListUsers {
    pub fn new() -> Self {
        Self {
            lists: ArcSwap::from_pointee(AHashMap::new()),
        }
    }

    /// Takes the lists of `settings` - of the files, and what the urls gave - in place of the ones
    /// before.
    pub fn publish(&self, settings: &SettingsCompiled) {
        let lists = settings
            .get_ip_white_lists()
            .into_iter()
            .map(|(id, entries)| (id, users_of(&entries)))
            .collect();

        self.lists.store(Arc::new(lists));
    }

    /// Whose the address `ip` is by the list `id`. A list which is not there says nothing.
    pub fn person_at(&self, id: &str, ip: IpAddr) -> Option<Email> {
        let IpAddr::V4(ip) = ip.to_canonical() else {
            return None;
        };

        self.lists.load().get(id)?.get(&ip).cloned()
    }

    /// Every address of the list `id` which is of somebody.
    pub fn people_of(&self, id: &str) -> Vec<(Ipv4Addr, Email)> {
        match self.lists.load().get(id) {
            Some(users) => users.iter().map(|(ip, user)| (*ip, user.clone())).collect(),
            None => Vec::new(),
        }
    }

    /// Next to the lists other tests have here.
    #[cfg(test)]
    pub fn add_for_tests(&self, id: &str, entries: &[&str]) {
        let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();

        self.lists.rcu(|lists| {
            let mut lists = AHashMap::clone(lists);
            lists.insert(id.to_string(), users_of(&entries));
            lists
        });
    }
}

/// Whose each address of `entries` is. It is of one person or of nobody: an address which is given
/// to two, or to a person and once more to nobody in particular, is one more people come from. A
/// range or a subnet with the address in it does not say whose it is, and changes nothing.
fn users_of(entries: &[String]) -> UsersOfList {
    // `None`: of nobody.
    let mut result: AHashMap<Ipv4Addr, Option<String>> = AHashMap::new();

    for entry in entries {
        let Ok(Some(WhitelistedIp::SingleIp { ip, user })) = WhitelistedIp::parse(entry) else {
            continue;
        };

        match result.entry(Ipv4Addr::from(ip)) {
            Entry::Vacant(entry) => {
                entry.insert(user);
            }
            Entry::Occupied(mut entry) => {
                if *entry.get() != user {
                    entry.insert(None);
                }
            }
        }
    }

    result
        .into_iter()
        .filter(|(ip, _)| is_of_somebody(*ip))
        .filter_map(|(ip, user)| Some((ip, Email::new(user?))))
        .collect()
}

/// claude.ai comes from the addresses of Anthropic for all of its users.
fn is_of_somebody(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !is_anthropic(IpAddr::V4(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::RealTimeConfigurationModel;

    fn person_at(lists: &IpListUsers, id: &str, ip: &str) -> Option<String> {
        lists
            .person_at(id, ip.parse().unwrap())
            .map(|user| user.as_str().to_string())
    }

    #[test]
    fn an_entry_says_whose_its_address_is() {
        let lists = IpListUsers::new();
        lists.add_for_tests(
            "office",
            &[
                "10.0.0.1:Ivan@example.com",
                "10.0.0.2:petr",
                "10.0.0.3",
                "10.0.0.0/24",
                "10.0.1.1-10.0.1.9",
                "*",
            ],
        );

        for (ip, user) in [
            ("10.0.0.1", Some("ivan@example.com")),
            ("::ffff:10.0.0.1", Some("ivan@example.com")),
            ("10.0.0.2", Some("petr")),
            // Let in, and it is not said whose they are.
            ("10.0.0.3", None),
            ("10.0.0.4", None),
            ("10.0.1.1", None),
            ("8.8.8.8", None),
            ("2001:db8::1", None),
        ] {
            assert_eq!(person_at(&lists, "office", ip).as_deref(), user, "{ip}");
        }

        assert_eq!(person_at(&lists, "home", "10.0.0.1"), None);

        let mut people: Vec<String> = lists
            .people_of("office")
            .into_iter()
            .map(|(ip, user)| format!("{ip} {}", user.as_str()))
            .collect();
        people.sort();
        assert_eq!(people, ["10.0.0.1 ivan@example.com", "10.0.0.2 petr"]);
        assert!(lists.people_of("home").is_empty());
    }

    /// Whoever comes from such an address signs in to be known.
    #[test]
    fn an_address_of_two_people_is_of_nobody() {
        let lists = IpListUsers::new();
        lists.add_for_tests(
            "office",
            &[
                // Two people, in any order and any number of times.
                "10.0.0.1:ivan@example.com",
                "10.0.0.1:petr@example.com",
                "10.0.0.1:ivan@example.com",
                // An office, and somebody who has told that they are there.
                "10.0.0.2",
                "10.0.0.2:ivan@example.com",
                "10.0.0.3:ivan@example.com",
                "10.0.0.3",
                // One person twice.
                "10.0.0.4:ivan@example.com",
                "10.0.0.4:IVAN@example.com",
            ],
        );

        for (ip, user) in [
            ("10.0.0.1", None),
            ("10.0.0.2", None),
            ("10.0.0.3", None),
            ("10.0.0.4", Some("ivan@example.com")),
        ] {
            assert_eq!(person_at(&lists, "office", ip).as_deref(), user, "{ip}");
        }
    }

    #[test]
    fn an_address_many_people_come_from_by_its_nature_is_of_nobody() {
        let lists = IpListUsers::new();
        lists.add_for_tests(
            "office",
            &["160.79.104.1:ivan", "0.0.0.0:ivan", "224.0.0.1:ivan"],
        );

        assert!(lists.people_of("office").is_empty());
    }

    #[test]
    fn the_lists_are_the_ones_of_the_files_and_of_the_urls() {
        let mut settings = SettingsCompiled::compile_for_tests(
            "hosts: {}\nip_white_lists:\n  office:\n  - 10.0.0.1:ivan@example.com\n  - 10.0.0.2:petr\n",
        );
        let answer = RealTimeConfigurationModel::parse(
            b"ip_white_lists:\n  office:\n  - 10.0.0.2\n  - 10.0.0.3:petr\n  vpn:\n  - 10.8.0.1:petr\n",
        )
        .unwrap()
        .unwrap();
        settings.set_real_time_answers(&[Arc::new(answer)]);

        let lists = IpListUsers::new();
        lists.publish(&settings);

        for (id, ip, user) in [
            ("office", "10.0.0.1", Some("ivan@example.com")),
            // The url says that it is of nobody in particular.
            ("office", "10.0.0.2", None),
            ("office", "10.0.0.3", Some("petr")),
            ("vpn", "10.8.0.1", Some("petr")),
            ("vpn", "10.0.0.1", None),
        ] {
            assert_eq!(person_at(&lists, id, ip).as_deref(), user, "{id} {ip}");
        }

        // The url gives them no more.
        settings.set_real_time_answers(&[]);
        lists.publish(&settings);

        assert_eq!(person_at(&lists, "vpn", "10.8.0.1"), None);
        assert_eq!(
            person_at(&lists, "office", "10.0.0.2").as_deref(),
            Some("petr")
        );
    }
}
