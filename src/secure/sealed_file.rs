use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::SECURE_KEY_LEN;

const MAGIC_LEN: usize = 4;

/// The magic, then the version.
const HEADER_LEN: usize = MAGIC_LEN + 1;

/// A kind of files the proxy encrypts with the files key of `/api/initialize`: the secure store,
/// the Google sessions. The header, a nonce, then the content under AES-256-GCM, with the header
/// for its associated data.
pub struct SealedFile {
    /// What it is called in the errors: `secure store`.
    pub name: &'static str,
    /// The first bytes of the file: which kind it is of.
    pub magic: &'static [u8; MAGIC_LEN],
    /// How the rest of the file is laid out.
    pub version: u8,
    /// Each kind is encrypted with a key of its own, derived from the files key - never with the
    /// files key itself.
    pub key_info: &'static [u8],
}

/// What reading a file with a files key found.
pub enum SealedFileLookup {
    Missing,
    Opened(Zeroizing<Vec<u8>>),
    /// The file is of this kind, and this key does not open it - or it is damaged, which AES-GCM
    /// can not tell from another key.
    WrongKey,
}

impl SealedFile {
    /// What is in the file at `path`, opened with `files_key`. An error is a file which can not be
    /// read, or which is not of this kind at all.
    pub fn read(
        &self,
        path: &str,
        files_key: &[u8; SECURE_KEY_LEN],
    ) -> Result<SealedFileLookup, String> {
        let name = self.name;

        let content = match std::fs::read(path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SealedFileLookup::Missing)
            }
            Err(err) => return Err(format!("the {name} {path} can not be read: {err}")),
        };

        if content.len() < HEADER_LEN + NONCE_LEN || &content[..MAGIC_LEN] != self.magic {
            return Err(format!(
                "{path} is not a {name} of my-reverse-proxy: it does not start the way one does"
            ));
        }

        if content[MAGIC_LEN] != self.version {
            return Err(format!(
                "the {name} {path} is of version {}, and this build reads version {}",
                content[MAGIC_LEN], self.version
            ));
        }

        let nonce: [u8; NONCE_LEN] = content[HEADER_LEN..HEADER_LEN + NONCE_LEN]
            .try_into()
            .expect("the length is checked above");

        let mut sealed = Zeroizing::new(content[HEADER_LEN + NONCE_LEN..].to_vec());

        let opened_len = match self.cipher(files_key).open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&content[..HEADER_LEN]),
            &mut sealed,
        ) {
            Ok(opened) => opened.len(),
            Err(_) => return Ok(SealedFileLookup::WrongKey),
        };

        sealed.truncate(opened_len);

        Ok(SealedFileLookup::Opened(sealed))
    }

    /// Writes `content` to `path`, encrypted with `files_key`: into a file next to it first, which
    /// then takes its place, so a file is never half written. It is the owner's only (`0600`).
    pub fn write(
        &self,
        path: &str,
        files_key: &[u8; SECURE_KEY_LEN],
        content: Vec<u8>,
    ) -> Result<(), String> {
        let name = self.name;

        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "the system random generator gives no nonce".to_string())?;

        let mut sealed = Zeroizing::new(content);

        let mut header = [0u8; HEADER_LEN];
        header[..MAGIC_LEN].copy_from_slice(self.magic);
        header[MAGIC_LEN] = self.version;

        self.cipher(files_key)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut *sealed,
            )
            .map_err(|_| format!("the {name} can not be encrypted"))?;

        let mut content = Vec::with_capacity(HEADER_LEN + NONCE_LEN + sealed.len());
        content.extend_from_slice(&header);
        content.extend_from_slice(&nonce);
        content.extend_from_slice(&sealed);

        crate::private_file::write_private_file(std::path::Path::new(path), &content)
            .map_err(|err| format!("the {name} {path} can not be written: {err}"))
    }

    fn cipher(&self, files_key: &[u8; SECURE_KEY_LEN]) -> LessSafeKey {
        let mut key = Zeroizing::new([0u8; SECURE_KEY_LEN]);

        hkdf::Hkdf::<Sha256>::new(None, files_key)
            .expand(self.key_info, &mut key[..])
            .expect("32 bytes is a length HKDF-SHA-256 gives");

        LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key[..]).expect("32 bytes is an AES-256 key"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One kind of files is not another one: neither by its first bytes, nor - when those are the
    /// same - by its key.
    #[test]
    fn a_file_of_one_kind_is_not_read_as_another() {
        let path = std::env::temp_dir()
            .join(format!("mrp-sealed-file-{}", uuid::Uuid::new_v4().simple()))
            .to_str()
            .unwrap()
            .to_string();

        let one = SealedFile {
            name: "first file",
            magic: b"MRP1",
            version: 1,
            key_info: b"test/one",
        };
        let of_another_magic = SealedFile {
            magic: b"MRP2",
            ..one
        };
        let of_another_key = SealedFile {
            key_info: b"test/another",
            ..one
        };
        let of_another_version = SealedFile { version: 2, ..one };

        one.write(&path, &[7u8; 32], b"content".to_vec()).unwrap();

        let opened = one.read(&path, &[7u8; 32]).unwrap();
        let not_this_kind = of_another_magic.read(&path, &[7u8; 32]).err().unwrap();
        let wrong_key = of_another_key.read(&path, &[7u8; 32]).unwrap();
        let another_version = of_another_version.read(&path, &[7u8; 32]).err().unwrap();

        std::fs::remove_file(&path).unwrap();

        assert!(matches!(opened, SealedFileLookup::Opened(content) if *content == b"content"));
        assert!(
            not_this_kind.contains("is not a first file"),
            "{not_this_kind}"
        );
        assert!(matches!(wrong_key, SealedFileLookup::WrongKey));
        assert!(
            another_version.contains("this build reads version 2"),
            "{another_version}"
        );
    }
}
