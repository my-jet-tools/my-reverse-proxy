/// What follows `prefix` in `text`, when `text` starts with it - in any letter case.
///
/// `text` is what a client sent. The length of `prefix` may end inside a letter of several bytes
/// there: such a text does not start with `prefix`, and a cut of it at that place would panic.
pub fn after_prefix_ignoring_case<'s>(text: &'s str, prefix: &str) -> Option<&'s str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;

    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_starts_with_the_prefix_or_does_not() {
        for (text, rest) in [
            ("Bearer token", Some("token")),
            ("BEARER token", Some("token")),
            ("bearer ", Some("")),
            ("Bearer", None),
            ("Basic token", None),
            ("", None),
            // The seventh byte is inside a letter.
            ("Bearer\u{e9} token", None),
            ("\u{431}\u{431}\u{431}\u{431}", None),
            ("Bearer \u{e9}", Some("\u{e9}")),
        ] {
            assert_eq!(after_prefix_ignoring_case(text, "Bearer "), rest, "{text}");
        }
    }
}
