use hyper::header::HeaderValue;

/// Whether `byte` can not be in the value of a header (RFC 9110, 5.5): a line break, a NUL or
/// another control character. The proxy writes a space in its place, so a value stays the value of
/// one header, wherever it came from.
pub fn is_out_of_header_values(byte: u8) -> bool {
    (byte < b' ' && byte != b'\t') || byte == 0x7f
}

/// `value` as hyper takes it - the very bytes [`super::Http1HeadersBuilder::push_header`] writes.
pub fn header_value_of(value: &str) -> HeaderValue {
    let bytes: Vec<u8> = value
        .bytes()
        .map(|byte| match is_out_of_header_values(byte) {
            true => b' ',
            false => byte,
        })
        .collect();

    HeaderValue::from_bytes(&bytes).unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h1_utils::Http1HeadersBuilder;

    #[test]
    fn a_value_is_the_same_for_hyper_and_for_the_h1_pipeline() {
        let every_byte: String = (0..=0x7f_u8).map(char::from).collect();

        for (value, expected) in [
            (
                "http://localhost/x?state=a b;c\u{e9}\t",
                "http://localhost/x?state=a b;c\u{e9}\t",
            ),
            ("a\r\nX-Another: b\n\0", "a  X-Another: b  "),
            ("a\u{1}b\u{7f}", "a b "),
            ("", ""),
        ] {
            assert_eq!(header_value_of(value).as_bytes(), expected.as_bytes());
        }

        for value in ["a\r\nb", "\u{e9}", every_byte.as_str()] {
            let mut head = Http1HeadersBuilder::new();
            head.push_header("X-User", value);

            let line = [b"X-User: ", header_value_of(value).as_bytes(), b"\r\n"].concat();
            assert_eq!(head.as_slice(), line);
        }
    }
}
