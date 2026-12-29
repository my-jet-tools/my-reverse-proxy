//! Standalone helper that generates an Ed25519 keypair in OpenSSH format,
//! ready to drop into the gateway settings.
//!
//! Usage:
//!     cargo run --bin gateway_keygen -- <out_path>
//!
//! Writes:
//!     <out_path>          — OpenSSH-format private key (referenced from
//!                            settings.ssh.<id>.private_key_file)
//!     <out_path>.pub      — OpenSSH-format public key. Of a client: drop the
//!                            path into gateway_server.authorized_keys. Of the
//!                            gateway server: its line is server_public_key of
//!                            every client

use std::io::Write;

use ed25519_dalek::SigningKey;
use ssh_key::private::Ed25519Keypair;
use ssh_key::{LineEnding, PrivateKey};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(out_path) = args.next() else {
        eprintln!("Usage: gateway_keygen <out_path>");
        std::process::exit(2);
    };

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("the system gives random bytes");
    let signing = SigningKey::from_bytes(&seed);
    let public_bytes = signing.verifying_key().to_bytes();
    let private_bytes = signing.to_bytes();

    let keypair = Ed25519Keypair {
        public: ssh_key::public::Ed25519PublicKey(public_bytes),
        private: ssh_key::private::Ed25519PrivateKey::from_bytes(&private_bytes),
    };

    let comment = format!(
        "gateway-{}",
        std::path::Path::new(&out_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("identity")
    );

    let private_key = PrivateKey::new(keypair.into(), comment.clone())
        .expect("Failed to construct OpenSSH private key");

    let private_pem = private_key
        .to_openssh(LineEnding::LF)
        .expect("Failed to encode OpenSSH private key");

    let public_openssh = private_key
        .public_key()
        .to_openssh()
        .expect("Failed to encode OpenSSH public key");

    let public_path = format!("{out_path}.pub");

    write_private_key(&out_path, private_pem.as_bytes()).expect("Failed to write private key file");

    let public_line = format!("{public_openssh} {comment}\n");
    std::fs::write(&public_path, public_line.as_bytes()).expect("Failed to write public key file");

    println!("Wrote {out_path} (priv) and {public_path} (pub).");
    println!("Public key OpenSSH line:");
    println!("    {public_openssh} {comment}");
}

/// Puts the key into a file only its owner reads - from its first byte on, and whatever the
/// permissions of the file which was there before were.
fn write_private_key(path: &str, key: &[u8]) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    options.open(path)?.write_all(key)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_private_key_is_of_its_owner_alone_whatever_was_there_before() {
        let path = std::env::temp_dir().join(format!("mrp-keygen-{}", std::process::id()));
        let path = path.to_str().unwrap();

        std::fs::write(path, "an older and a longer key").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private_key(path, b"a new key").unwrap();

        assert_eq!(std::fs::read(path).unwrap(), b"a new key");
        let permissions = std::fs::metadata(path).unwrap().permissions();
        assert_eq!(permissions.mode() & 0o777, 0o600);

        std::fs::remove_file(path).unwrap();
    }
}
