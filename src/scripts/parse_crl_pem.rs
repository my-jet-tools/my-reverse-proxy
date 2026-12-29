use my_tls::crl::CrlRecord;
use rust_extensions::date_time::DateTimeAsMicroseconds;
use x509_parser::{certificate::X509Certificate, num_bigint::BigUint};

/// What a revocation list says.
pub struct RevocationList {
    pub records: Vec<CrlRecord>,
    /// Till when a new list was to come, if that is over: a certificate revoked since may not be in
    /// this one. A YAML array of serials does not say.
    pub overdue_since: Option<DateTimeAsMicroseconds>,
}

/// The revoked serials of the revocation list of `ca`, in either of the two forms it comes in:
///
/// - an X.509 CRL in PEM (`-----BEGIN X509 CRL-----`), the way a CA tool writes it, signed by the
///   ca - [`parse_crl_pem`];
/// - a YAML array of serials - `- 5`, `[]` when none is revoked - the way ca-api's
///   `GET /api/revoked/v1/list` answers. A serial is a decimal integer; one too big for a YAML
///   integer may come as a string of decimal digits.
///
/// Used for every revocation list this process reads - the one an operator uploads and the one
/// behind a configured `revocation_list:` source - so both paths yield the same revocation set.
pub fn parse_revocation_list(
    src: &[u8],
    ca: &X509Certificate<'_>,
) -> Result<RevocationList, String> {
    if src
        .windows(PEM_BEGIN.len())
        .any(|window| window == PEM_BEGIN)
    {
        return parse_crl_pem(src, ca);
    }

    Ok(RevocationList {
        records: parse_revoked_serials(src)?,
        overdue_since: None,
    })
}

const PEM_BEGIN: &[u8] = b"-----BEGIN";

/// A YAML array of revoked serials. A YAML list carries no dates: the moment it is read stands in
/// for them - nothing reads the date, a certificate is refused by its serial alone.
fn parse_revoked_serials(src: &[u8]) -> Result<Vec<CrlRecord>, String> {
    let not_a_list = |why: &str| {
        format!(
            "The revocation list is neither an X.509 CRL in PEM nor a YAML array of serials: {why}"
        )
    };

    if src.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Err(not_a_list("it is empty"));
    }

    let items: Vec<serde_yaml::Value> = serde_yaml::from_slice(src)
        .map_err(|err| not_a_list(&crate::settings::reading_error(&err)))?;

    let read_at = DateTimeAsMicroseconds::now();

    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let serial = match item {
                serde_yaml::Value::Number(number) => number.as_u64().map(BigUint::from),
                serde_yaml::Value::String(text)
                    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
                {
                    BigUint::parse_bytes(text.as_bytes(), 10)
                }
                _ => None,
            };

            let serial = serial.ok_or_else(|| {
                format!(
                    "The revocation list: item #{} is not a serial - a non-negative decimal integer",
                    index + 1
                )
            })?;

            Ok(CrlRecord {
                serial,
                revoked: read_at,
            })
        })
        .collect()
}

/// Reads the revoked serials out of a certificate revocation list in PEM format.
///
/// Such a list is often read over plain http - it is signed, and nobody can change it on its way.
/// That holds for who checks the signature. A file may hold the lists of several authorities - of a
/// whole chain - and a serial of another one is not of a certificate of `ca`: only what `ca` has
/// signed is taken.
///
/// `my_tls::crl::read` is not used: it unwraps its way through both the PEM and the DER (a
/// malformed file panics the caller) and it only ever looks at the FIRST block of the file,
/// which would silently ignore the rest of a multi-block CRL bundle.
fn parse_crl_pem(src: &[u8], ca: &X509Certificate<'_>) -> Result<RevocationList, String> {
    use x509_parser::prelude::FromDer;

    let mut reader = std::io::BufReader::new(src);

    let mut result = Vec::new();
    let mut found = false;
    // Of the lists of the ca: when the last of them is to be replaced. A list may not say.
    let mut next_update = Some(i64::MIN);

    for crl_der in rustls_pemfile::crls(&mut reader) {
        let crl_der = crl_der.map_err(|err| format!("Error reading the CRL PEM: {}", err))?;

        let (_, list) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(crl_der.as_ref())
                .map_err(|err| format!("The provided CRL is not a valid X509 CRL: {}", err))?;

        if list.verify_signature(ca.public_key()).is_err() {
            if list.issuer().as_raw() == ca.subject().as_raw() {
                return Err(format!(
                    "The provided CRL says it is of '{}', and is not signed with the key of that ca",
                    ca.subject()
                ));
            }

            continue;
        }

        found = true;
        next_update = match (next_update, list.next_update()) {
            (Some(others), Some(this)) => Some(others.max(this.timestamp())),
            _ => None,
        };

        for revoked in list.iter_revoked_certificates() {
            result.push(CrlRecord {
                serial: revoked.serial().clone(),
                // Unix SECONDS - built explicitly, DateTimeAsMicroseconds::from(i64) guesses
                // the unit by magnitude.
                revoked: DateTimeAsMicroseconds::new(
                    revoked.revocation_date.timestamp() * 1_000_000,
                ),
            });
        }
    }

    if !found {
        return Err(format!(
            "There is no '-----BEGIN X509 CRL-----' block signed by the ca '{}' in the provided revocation list",
            ca.subject()
        ));
    }

    // Unix seconds, as above.
    let overdue_since = next_update
        .map(|seconds| DateTimeAsMicroseconds::new(seconds.saturating_mul(1_000_000)))
        .filter(|moment| *moment < DateTimeAsMicroseconds::now());

    Ok(RevocationList {
        records: result,
        overdue_since,
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
        ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
        RevokedCertParams, SerialNumber,
    };
    use x509_parser::num_bigint::BigUint;

    use crate::tcp_listener::https::ClientCertificateCa;

    use super::{parse_revocation_list, RevocationList, X509Certificate};

    struct TestCa {
        cert: rcgen::Certificate,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestCa {
        fn new(cn: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

            Self {
                cert: params.self_signed(&key).unwrap(),
                issuer: Issuer::new(params, key),
            }
        }

        /// A CRL in PEM which names `serials`; the next one is to come in the year given.
        fn crl(&self, serials: &[u64], next_update: i32) -> String {
            CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2020, 1, 1),
                next_update: rcgen::date_time_ymd(next_update, 1, 1),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: serials
                    .iter()
                    .map(|serial| RevokedCertParams {
                        serial_number: SerialNumber::from(*serial),
                        revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            }
            .signed_by(&self.issuer)
            .unwrap()
            .pem()
            .unwrap()
        }

        fn read(&self, src: &str) -> Result<RevocationList, String> {
            use x509_parser::prelude::FromDer;

            let (_, ca) = X509Certificate::from_der(self.cert.der()).unwrap();
            parse_revocation_list(src.as_bytes(), &ca)
        }

        fn serials(&self, src: &str) -> Vec<BigUint> {
            self.read(src)
                .unwrap_or_else(|err| panic!("{src:?}: {err}"))
                .records
                .into_iter()
                .map(|record| record.serial)
                .collect()
        }
    }

    fn ca() -> TestCa {
        TestCa::new("revocation test ca")
    }

    fn numbers(serials: &[u64]) -> Vec<BigUint> {
        serials.iter().copied().map(BigUint::from).collect()
    }

    /// What ca-api's `/api/revoked/v1/list` answers: serde_yaml of a `Vec<u64>`.
    #[test]
    fn a_yaml_array_of_serials_is_a_revocation_list() {
        let ca = ca();

        assert_eq!(ca.serials("- 5\n- 6\n"), numbers(&[5, 6]));
        assert_eq!(
            ca.serials("[5, 18446744073709551615]"),
            numbers(&[5, u64::MAX])
        );
        assert!(ca.serials("[]\n").is_empty());

        // Beyond a YAML integer: a string of digits.
        assert_eq!(
            ca.serials("- '340282366920938463463374607431768211456'\n"),
            [BigUint::parse_bytes(b"340282366920938463463374607431768211456", 10).unwrap()]
        );
    }

    #[test]
    fn a_yaml_which_is_not_an_array_of_serials_is_an_error() {
        let ca = ca();

        for src in [
            "",
            "  \n",
            "- -1\n",
            "- 1.5\n",
            "- abc\n",
            "- ''\n",
            "- '0x1f'\n",
            "- [1]\n",
            "hosts: {}\n",
            "5\n",
            "nothing here at all",
        ] {
            assert!(ca.read(src).is_err(), "{src:?}");
        }
    }

    #[test]
    fn a_crl_the_ca_has_signed_is_a_revocation_list() {
        let ca = ca();

        assert_eq!(ca.serials(&ca.crl(&[5, 6], 2100)), numbers(&[5, 6]));
        assert!(ca.serials(&ca.crl(&[], 2100)).is_empty());
    }

    /// A list of a whole chain, one block after another: a serial of another ca is not of a
    /// certificate of this one.
    #[test]
    fn of_a_list_of_several_cas_the_serials_of_this_one_are_taken() {
        let (ca, root) = (ca(), TestCa::new("root"));

        let of_both = format!("{}{}", root.crl(&[7], 2100), ca.crl(&[5], 2100));
        assert_eq!(ca.serials(&of_both), numbers(&[5]));
        assert_eq!(root.serials(&of_both), numbers(&[7]));

        let of_one = format!("{}{}", ca.crl(&[5], 2100), ca.crl(&[6], 2100));
        assert_eq!(ca.serials(&of_one), numbers(&[5, 6]));
    }

    /// A CRL comes over plain http too: it is the signature which tells it was not changed.
    #[test]
    fn a_crl_the_ca_has_not_signed_is_an_error() {
        let ca = ca();

        // Of another ca, and of one with the same name and another key.
        for other in [TestCa::new("other"), TestCa::new("revocation test ca")] {
            assert!(ca.read(&other.crl(&[], 2100)).is_err());
        }

        // Next to the one of the ca as well.
        let same_name = TestCa::new("revocation test ca");
        let both = format!("{}{}", ca.crl(&[5], 2100), same_name.crl(&[], 2100));
        assert!(ca.read(&both).is_err());

        // `my_tls` ships a real one, of a ca nobody has here.
        assert!(ca.read(my_tls::crl::EMPTY_CRL).is_err());
    }

    #[test]
    fn a_crl_whose_time_is_over_is_taken_and_says_so() {
        let ca = ca();

        let old = ca.read(&ca.crl(&[5], 2021)).unwrap();
        assert_eq!(old.records.len(), 1);
        assert!(old
            .overdue_since
            .unwrap()
            .to_rfc3339()
            .starts_with("2021-01-01"));

        let fresh = ca.read(&ca.crl(&[5], 2100)).unwrap();
        assert!(fresh.overdue_since.is_none());

        // The last one counts: it has what the others have.
        let both = format!("{}{}", ca.crl(&[5], 2021), ca.crl(&[5, 6], 2100));
        assert!(ca.read(&both).unwrap().overdue_since.is_none());

        assert!(ca.read("[5]").unwrap().overdue_since.is_none());
    }

    /// This is the whole point of not calling `my_tls::crl::read` on operator input.
    #[test]
    fn broken_material_is_an_error_not_a_panic() {
        let ca = ca();

        for src in [
            "-----BEGIN X509 CRL-----\nnot base64\n-----END X509 CRL-----",
            "-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----",
            // A certificate is not a revocation list.
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        ] {
            assert!(ca.read(src).is_err(), "{src}");
        }

        assert!(ca.read(&ca.cert.pem()).is_err());
    }

    /// The serials of the list refuse the client certificates with them, and only those - the way
    /// ca-api numbers the certificates it issues (`SerialNumber::from(u64)`).
    #[test]
    fn a_client_certificate_whose_serial_is_listed_is_refused() {
        let ca = ca();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "partner");
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client_params.serial_number = Some(SerialNumber::from(5u64));
        let client_cert = client_params.signed_by(&client_key, &ca.issuer).unwrap();

        let verify = |list: &str| {
            let ca =
                ClientCertificateCa::new(vec![ca.cert.der().clone()], None, vec![], None).unwrap();
            let serials = ca.read_revocation_list(list.as_bytes()).unwrap();

            ca.with_crl(serials, None, true)
                .verify_cert(client_cert.der(), "revocation-test", None)
                .is_ok()
        };

        assert!(verify("[]\n"), "nothing is revoked");
        assert!(verify("- 6\n- 7\n"), "another serial is revoked");
        assert!(!verify("- 6\n- 5\n"), "serial 5 is revoked");

        assert!(verify(&ca.crl(&[6], 2100)), "another serial is revoked");
        assert!(!verify(&ca.crl(&[6, 5], 2100)), "serial 5 is revoked");
        assert!(!verify(&ca.crl(&[5], 2021)), "it is revoked all the same");
    }
}
