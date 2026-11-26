//! Writing files that hold secrets, and taking turns at changing them.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, Result};

/// Replaces `path` with `contents`, readable by the owner only.
///
/// The parent directory is created if missing, also owner-only, and so is
/// every directory above it that had to be created with it. The data goes to
/// a temporary file that is then renamed over `path`, so a reader never sees
/// half a file and a crash leaves the old one intact.
pub(crate) fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    create_parent(path)?;

    let (temporary, mut file) = create_temporary(path).map_err(io_error("write", path))?;
    let written = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        // Best effort: the write already failed, and that is the error to report.
        let _ = fs::remove_file(&temporary);
    }
    written.map_err(io_error("write", path))
}

/// Waits for the lock file at `path` and takes it. The lock is held until
/// the file this returns is dropped.
///
/// This is a lock between processes (`flock` on Unix), for the time one of
/// them reads a file, changes what it read and writes it back. It is a file
/// of its own because the file it protects is replaced at every write.
///
/// `None` means the filesystem has no locks to give. tnet then goes on
/// without one, as it would have to anyway.
pub(crate) fn lock(path: &Path) -> Result<Option<fs::File>> {
    create_parent(path)?;

    let file = open_lock_file(path).map_err(io_error("open", path))?;
    match file.lock() {
        Ok(()) => Ok(Some(file)),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(err) => Err(io_error("lock", path)(err)),
    }
}

/// Makes an [`Error::Io`] out of an I/O error, for `map_err`.
fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_path_buf();
    move |source| Error::Io {
        action,
        path,
        source,
    }
}

/// Creates the directory `path` is in, if it is missing.
fn create_parent(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        create_private_dirs(dir).map_err(io_error("create", dir))?;
    }
    Ok(())
}

/// How many temporary files this process has named, for telling them apart.
static TEMPORARY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Creates a new, empty file beside `path` to write its next contents to,
/// readable by the owner only, and returns its name with it.
///
/// The name has this process's ID and a count in it, so no two writers share
/// a file: not two threads of this process, and not two processes. Should
/// the name be taken all the same (left behind by a process that had this ID
/// and was killed, or in use by one that has it in another container), the
/// next one is tried. The file is never one that was there before, so its
/// permissions are the ones asked for here.
fn create_temporary(path: &Path) -> io::Result<(PathBuf, fs::File)> {
    loop {
        let count = TEMPORARY_COUNT.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("tmp-{}-{count}", std::process::id()));
        match create_private(&temporary) {
            Ok(file) => return Ok((temporary, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn open_lock_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Creates `dir` and any missing directory above it, each of them owner-only.
///
/// The token cache is often the first file written, and its directory is one
/// level below tnet's home. Giving the mode to `DirBuilder` covers the home
/// directory too; `create_dir_all` followed by a `chmod` of `dir` would leave
/// it with the default permissions.
#[cfg(unix)]
fn create_private_dirs(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

// Elsewhere, files get the platform's default protection for a user profile.
#[cfg(not(unix))]
fn create_private(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(not(unix))]
fn open_lock_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_dirs(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes_owner_only_files_in_an_owner_only_directory() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("home");
        let file = dir.join("config.toml");

        write_private(&file, b"one").unwrap();
        write_private(&file, b"two").unwrap();

        assert_eq!(fs::read_to_string(&file).unwrap(), "two");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&dir), 0o700);
        let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "the temporary file should be gone");
    }

    #[test]
    fn a_directory_created_on_the_way_is_owner_only_too() {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().join("home");
        let cache = home.join("cache");

        // The order of `tnet auth add` in a new home: the token cache is
        // written before the config.
        write_private(&cache.join("tokens.json"), b"{}").unwrap();
        write_private(&home.join("config.toml"), b"").unwrap();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&cache), 0o700);
        assert_eq!(mode(&home), 0o700);
    }

    #[test]
    fn a_file_already_at_the_temporary_name_is_left_alone() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("config.toml");

        // The next names in line are taken, by files that anyone may read.
        // Other tests write files while this one runs and move the count
        // on, which is why more than one name is taken.
        let next = TEMPORARY_COUNT.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 64)
            .map(|count| file.with_extension(format!("tmp-{}-{count}", std::process::id())))
            .collect();
        for name in &taken {
            fs::write(name, "in the way").unwrap();
            fs::set_permissions(name, fs::Permissions::from_mode(0o666)).unwrap();
        }

        write_private(&file, b"contents").unwrap();

        assert_eq!(fs::read_to_string(&file).unwrap(), "contents");
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the file must not inherit another's mode");
        for name in &taken {
            assert_eq!(fs::read_to_string(name).unwrap(), "in the way");
        }
    }

    #[test]
    fn a_bare_file_name_has_no_directory_to_create() {
        // Its parent is the empty path, which stands for the directory the
        // process is in, and is not an error.
        assert_eq!(Path::new("config.toml").parent(), Some(Path::new("")));
        create_parent(Path::new("config.toml")).unwrap();
    }

    #[test]
    fn a_lock_is_held_until_it_is_dropped() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("home").join("config.lock");

        let held = lock(&path).unwrap().expect("this filesystem has locks");
        // A second opening of the file is refused the lock while the first
        // holds it, and gets it afterwards.
        let other = open_lock_file(&path).unwrap();
        assert!(other.try_lock().is_err());
        drop(held);
        other.try_lock().unwrap();
    }
}
