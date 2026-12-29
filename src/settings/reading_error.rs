use std::fmt::Display;

/// What serde writes before a value it did not expect, up to and with the quote. A string goes in
/// double quotes, escaped as a literal of Rust.
const QUOTED_VALUES: [&str; 4] = ["string \"", "integer `", "floating point `", "character `"];

/// `err` of reading a document of settings - as it is told on the console, on a page of the control
/// port, to an MCP client. No value of the document is in it: one may be a secret, written where it
/// does not belong. Where the document is wrong, and which key of it is unknown or missing, is.
pub fn reading_error(err: &impl Display) -> String {
    let text = err.to_string();

    let mut result = String::with_capacity(text.len());
    let mut rest = text.as_str();

    while let Some((start, quoted)) = first_quoted_value(rest) {
        let value = &rest[start + quoted.len()..];
        let quote = &quoted[quoted.len() - 1..];

        result.push_str(&rest[..start + quoted.len()]);
        result.push_str("***");

        let Some(end) = end_of_value(value, quote) else {
            return result;
        };

        result.push_str(quote);
        rest = &value[end + quote.len()..];
    }

    result.push_str(rest);
    result
}

fn first_quoted_value(text: &str) -> Option<(usize, &'static str)> {
    QUOTED_VALUES
        .into_iter()
        .filter_map(|quoted| Some((text.find(quoted)?, quoted)))
        .min()
}

fn end_of_value(value: &str, quote: &str) -> Option<usize> {
    if quote != "\"" {
        return value.find(quote);
    }

    let mut escaped = false;

    value.bytes().position(|byte| {
        let ends = byte == b'"' && !escaped;
        escaped = byte == b'\\' && !escaped;
        ends
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::SettingsModel;

    #[test]
    fn a_value_is_not_told_and_its_place_is() {
        for (yaml, place) in [
            // A key where a list of keys belongs.
            ("api_keys:\n  orders: s3cret\n", "api_keys.orders"),
            ("api_keys:\n  orders: 's3 \"cret\\ `x` s3cret'\n", "line 2"),
            ("variables: s3cret\n", "variables"),
            ("hosts: 73737\n", "hosts"),
            ("hosts: 73.737\n", "hosts"),
            ("hosts:\n  a: s3cret\n", "hosts.a"),
        ] {
            let err = my_settings_reader::serde_yaml::from_str::<SettingsModel>(yaml)
                .err()
                .unwrap_or_else(|| panic!("{yaml} is read"));
            let told = reading_error(&err);

            assert!(
                err.to_string().contains("cret") || err.to_string().contains("737"),
                "the reader does not quote the value: {err}"
            );
            assert!(!told.contains("cret") && !told.contains("737"), "{told}");
            assert!(told.contains("***") && told.contains(place), "{told}");
        }
    }

    #[test]
    fn an_error_without_a_value_stays_as_it_is() {
        for text in [
            "hosts.a: unknown field `loctions`, expected one of `endpoint`, `locations` at line 2 column 3",
            "missing field `urls`",
            "did not find expected ',' or ']' at line 3 column 1, while parsing a flow sequence",
        ] {
            assert_eq!(reading_error(&text), text);
        }

        // One which does not end is not told to its end.
        assert_eq!(
            reading_error(&"invalid type: string \"s3cret"),
            "invalid type: string \"***"
        );
    }
}
