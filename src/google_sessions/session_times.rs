/// For how long a browser which is back from Google counts as signed in at any address. In some
/// networks every connection has an address of its own: without this the browser would go from the
/// proxy to Google and back for ever.
const JUST_SIGNED_IN_SEC: i64 = 10 * 60;

/// How long who signed in with Google is let in: `same_ip_session_expiration` and
/// `other_ip_session_expiration`, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimes {
    /// At an address the person has signed in from: counted from their last sign-in there.
    pub same_ip_sec: i64,
    /// At any other one: counted from the issue of the session.
    pub other_ip_sec: i64,
}

impl SessionTimes {
    pub fn of_minutes(same_ip: u32, other_ip: u32) -> Self {
        Self {
            same_ip_sec: i64::from(same_ip) * 60,
            other_ip_sec: i64::from(other_ip) * 60,
        }
    }

    /// Whether a session issued at `issued` is let in at `now`: see [`Self::let_in_until`].
    pub fn let_in(&self, now: i64, issued: i64, signed_in_here: Option<i64>) -> bool {
        now < self.let_in_until(issued, signed_in_here)
    }

    /// Until when a session issued at `issued` is let in. `signed_in_here`: when the person signed
    /// in with Google from the address of the request last, by any of their sessions - so one
    /// sign-in brings back every session they have there.
    pub fn let_in_until(&self, issued: i64, signed_in_here: Option<i64>) -> i64 {
        let anywhere = issued + self.other_ip_sec;

        match signed_in_here {
            Some(signed_in) => anywhere.max(signed_in + self.same_ip_sec),
            None => anywhere,
        }
    }

    /// When the person of a browser has shown who they are at the address it is at now. `None`: they
    /// have not, or it is over - the browser may be let in all the same, for
    /// `other_ip_session_expiration`. `issued`: when the browser signed in; `signed_in_here`: as in
    /// [`Self::let_in`].
    pub fn shown_here(&self, now: i64, issued: i64, signed_in_here: Option<i64>) -> Option<i64> {
        let just_now =
            (now < issued + self.longest_sec().min(JUST_SIGNED_IN_SEC)).then_some(issued);
        let here = signed_in_here.filter(|signed_in| now < signed_in + self.same_ip_sec);

        just_now.max(here)
    }

    /// The longest a session lasts with no other sign-in.
    pub fn longest_sec(&self) -> i64 {
        self.same_ip_sec.max(self.other_ip_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60;

    #[test]
    fn a_session_lasts_by_the_address_it_comes_from() {
        // A week and a day.
        let times = SessionTimes::of_minutes(10080, 1440);
        let issued = 1_000_000;

        for (after, signed_in_here, let_in) in [
            (0, None, true),
            (DAY - 1, None, true),
            (DAY, None, false),
            (DAY, Some(issued), true),
            (7 * DAY - 1, Some(issued), true),
            (7 * DAY, Some(issued), false),
            // Another sign-in there since: the old session is let in again.
            (13 * DAY - 1, Some(issued + 6 * DAY), true),
            (13 * DAY, Some(issued + 6 * DAY), false),
        ] {
            assert_eq!(
                times.let_in(issued + after, issued, signed_in_here),
                let_in,
                "{after} {signed_in_here:?}"
            );
        }

        for (signed_in_here, until) in [
            (None, issued + DAY),
            (Some(issued), issued + 7 * DAY),
            // The person signed in there before the session was issued: its day is longer.
            (Some(issued - 6 * DAY - 1), issued + DAY),
        ] {
            assert_eq!(times.let_in_until(issued, signed_in_here), until);
        }
    }

    #[test]
    fn a_person_has_shown_who_they_are_where_they_signed_in_and_for_some_minutes_anywhere() {
        const MINUTE: i64 = 60;

        // A week and a day.
        let times = SessionTimes::of_minutes(10080, 1440);
        let issued = 10 * DAY;

        for (after, signed_in_here, expected) in [
            (10 * MINUTE - 1, None, Some(issued)),
            // It is let in for a day, but the person has not signed in here.
            (10 * MINUTE, None, None),
            (7 * DAY - 1, Some(issued), Some(issued)),
            (7 * DAY, Some(issued), None),
            // Another browser signed in here before, and another one since.
            (DAY, Some(issued - 2 * DAY), Some(issued - 2 * DAY)),
            (6 * DAY, Some(issued + 5 * DAY), Some(issued + 5 * DAY)),
            // The last one counts, while this browser is just back from Google.
            (0, Some(issued - 2 * DAY), Some(issued)),
        ] {
            assert_eq!(
                times.shown_here(issued + after, issued, signed_in_here),
                expected,
                "{after} {signed_in_here:?}"
            );
        }

        // It is not longer than the session itself.
        let times = SessionTimes::of_minutes(1, 0);
        assert_eq!(times.shown_here(MINUTE - 1, 0, None), Some(0));
        assert_eq!(times.shown_here(MINUTE, 0, None), None);
    }

    #[test]
    fn with_no_time_for_other_addresses_a_session_is_of_the_addresses_of_the_sign_ins() {
        let times = SessionTimes::of_minutes(60, 0);

        assert!(!times.let_in(100, 100, None));
        assert!(times.let_in(100, 100, Some(100)));
        assert_eq!(times.longest_sec(), 3600);
    }
}
