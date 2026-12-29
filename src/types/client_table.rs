use ahash::AHashMap;

use super::ClientKey;

/// Below so many clients nobody is forgotten: the table takes no memory to speak of.
const FORGET_FROM: usize = 10_000;

/// No table keeps more clients than this, whatever comes from the net: tens of megabytes at the
/// most.
const MAX_CLIENTS: usize = 200_000;

/// What is known of each client, in the tables which count by address - of the ones which tell
/// something. A client whose record tells nothing any more is forgotten, in one go for all of them,
/// each time the table has doubled: a new client does not cost a walk through the others.
pub struct ClientTable<TRecord> {
    clients: AHashMap<ClientKey, TRecord>,
    forget_at: usize,
}

impl<TRecord> ClientTable<TRecord> {
    pub fn new() -> Self {
        Self {
            clients: AHashMap::new(),
            forget_at: FORGET_FROM,
        }
    }

    pub fn get(&self, client: &ClientKey) -> Option<&TRecord> {
        self.clients.get(client)
    }

    pub fn get_mut(&mut self, client: &ClientKey) -> Option<&mut TRecord> {
        self.clients.get_mut(client)
    }

    /// The record of `client`, `new` when it has none.
    ///
    /// `tells_something`: a record without it can go. `seen_at`: when there are too many of the
    /// others, the clients which came last are the ones to stay.
    pub fn get_or_insert<TMoment: Ord + Copy>(
        &mut self,
        client: ClientKey,
        new: TRecord,
        tells_something: impl Fn(&TRecord) -> bool,
        seen_at: impl Fn(&TRecord) -> TMoment,
    ) -> &mut TRecord {
        if self.clients.len() >= self.forget_at && !self.clients.contains_key(&client) {
            self.retain(tells_something);

            if self.clients.len() > MAX_CLIENTS / 2 {
                self.keep_the_later_half(seen_at);
            }

            self.forget_at = (self.clients.len() * 2).clamp(FORGET_FROM, MAX_CLIENTS);
        }

        self.clients.entry(client).or_insert(new)
    }

    pub fn remove(&mut self, client: &ClientKey) -> Option<TRecord> {
        self.clients.remove(client)
    }

    pub fn retain(&mut self, stays: impl Fn(&TRecord) -> bool) {
        self.clients.retain(|_, record| stays(record));
    }

    pub fn records(&self) -> impl Iterator<Item = &TRecord> {
        self.clients.values()
    }

    fn keep_the_later_half<TMoment: Ord + Copy>(&mut self, seen_at: impl Fn(&TRecord) -> TMoment) {
        let mut moments: Vec<TMoment> = self.clients.values().map(&seen_at).collect();
        let half = moments.len() / 2;
        let (_, middle, _) = moments.select_nth_unstable(half);
        let middle = *middle;

        self.retain(|record| seen_at(record) > middle);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn client(number: usize) -> ClientKey {
        ClientKey::of(Ipv4Addr::from(0x0a00_0000 + number as u32).into())
    }

    /// The record of each client is its number, and the one who came last has the largest.
    fn come(table: &mut ClientTable<usize>, number: usize, tells_something: bool) {
        table.get_or_insert(
            client(number),
            number,
            |_| tells_something,
            |seen_at| *seen_at,
        );
    }

    #[test]
    fn a_client_has_one_record() {
        let mut table = ClientTable::new();

        come(&mut table, 1, true);
        *table.get_mut(&client(1)).unwrap() = 7;
        come(&mut table, 1, true);

        assert_eq!(table.get(&client(1)), Some(&7));
        assert_eq!(table.get(&client(2)), None);
        assert_eq!(table.remove(&client(1)), Some(7));
        assert_eq!(table.records().count(), 0);
    }

    #[test]
    fn who_tells_nothing_is_forgotten_once_there_are_many() {
        let mut table = ClientTable::new();

        for number in 0..FORGET_FROM {
            come(&mut table, number, false);
        }
        assert_eq!(table.records().count(), FORGET_FROM);

        // One which is there already takes no room.
        come(&mut table, 5, false);
        assert_eq!(table.records().count(), FORGET_FROM);

        come(&mut table, FORGET_FROM, false);
        assert_eq!(table.records().count(), 1);
    }

    #[test]
    fn a_table_of_busy_clients_is_walked_through_each_time_it_doubles() {
        let mut table = ClientTable::new();

        for number in 0..=FORGET_FROM {
            come(&mut table, number, true);
        }

        assert_eq!(table.records().count(), FORGET_FROM + 1);
        assert_eq!(table.forget_at, 2 * FORGET_FROM);
    }

    #[test]
    fn a_table_has_an_end_and_the_last_clients_stay() {
        let mut table = ClientTable::new();

        for number in 0..=MAX_CLIENTS {
            come(&mut table, number, true);
            assert!(table.clients.len() <= MAX_CLIENTS);
        }

        assert!(table.get(&client(0)).is_none());
        assert!(table.get(&client(MAX_CLIENTS)).is_some());
        assert!(table.get(&client(MAX_CLIENTS - 1)).is_some());
    }
}
