//! Files which are not for everybody on the host to read: the ones with secrets, and the logs.

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

/// Puts `content` into the file `path`, and makes it a file only its owner reads - from its first
/// byte on, and whatever the permissions of the file which was there before were.
///
/// It is written next to `path` and takes its place at once: whoever reads it, and a proxy which was
/// stopped in the middle of it, has the file as it was or as it is now.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty());

    if let Some(folder) = folder {
        std::fs::create_dir_all(folder)?;
    }

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".tmp-{}", std::process::id()));
    let temporary = PathBuf::from(temporary);

    // One which was left there would keep the permissions it has.
    let _ = std::fs::remove_file(&temporary);

    let written =
        write_new_file(&temporary, content).and_then(|_| std::fs::rename(&temporary, path));

    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }

    written
}

fn write_new_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut file = open(OpenOptions::new().write(true).create_new(true), 0o600, path)?;
    file.write_all(content)?;
    file.sync_all()
}

/// Puts `content` into the file `path` itself: one of the operator, which may be a link, or mounted
/// into a container alone - another file can not take its place. It keeps the permissions it has;
/// when it was not there, only its owner reads it.
pub fn overwrite_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut file = open(
        OpenOptions::new().write(true).create(true).truncate(true),
        0o600,
        path,
    )?;
    file.write_all(content)?;
    file.sync_all()
}

/// The file of a log, to write to its end. A new one is for its owner and the group: a log has the
/// addresses of the clients and what they asked for, with the query of it.
pub fn open_log_file(path: &Path) -> std::io::Result<File> {
    open(OpenOptions::new().create(true).append(true), 0o640, path)
}

/// `mode`: the permissions of the file, if it is a new one.
#[cfg_attr(not(unix), allow(unused_variables))]
fn open(options: &mut OpenOptions, mode: u32, path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }

    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_folder() -> PathBuf {
        std::env::temp_dir().join(format!("mrp-private-{}", uuid::Uuid::new_v4().simple()))
    }

    #[cfg(unix)]
    fn permissions(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_permissions(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_private_file_is_of_its_owner_alone_and_nothing_is_left_beside_it() {
        let folder = temp_folder();
        let path = folder.join("keys").join("key.json");

        write_private_file(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        // One which was there already, for everybody to read.
        #[cfg(unix)]
        set_permissions(&path, 0o644);

        write_private_file(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");

        #[cfg(unix)]
        assert_eq!(permissions(&path), 0o600);

        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );

        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_the_operator_stays_where_it_is_and_as_open_as_it_is() {
        let folder = temp_folder();
        std::fs::create_dir_all(&folder).unwrap();

        let path = folder.join("dynamic.yaml");
        overwrite_file(&path, b"the first and the longer one").unwrap();
        assert_eq!(permissions(&path), 0o600);

        set_permissions(&path, 0o660);
        let link = folder.join("link.yaml");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        overwrite_file(&link, b"second").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(permissions(&path), 0o660);

        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_log_is_not_for_everybody_and_is_written_to_its_end() {
        let folder = temp_folder();
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("access.log");

        for line in ["one\n", "two\n"] {
            open_log_file(&path)
                .unwrap()
                .write_all(line.as_bytes())
                .unwrap();
        }

        assert_eq!(std::fs::read(&path).unwrap(), b"one\ntwo\n");
        assert_eq!(permissions(&path) & 0o007, 0);

        std::fs::remove_dir_all(&folder).unwrap();
    }
}
