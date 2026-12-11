//! Daemon-owned journal cursor store (TASK-013).
//!
//! A single-line plain file holding the `__CURSOR` of the last journal
//! record whose JSONL events were successfully written. Class A
//! (ADR-005 as extended by D-012-05 / PD-7-011): the daemon account
//! owns the file and its directory; file mode 0600, directory mode
//! 0700.
//!
//! The write is atomic: a temp file in the same directory is written,
//! `fsync`ed, renamed over the target, and the directory is `fsync`ed
//! so the rename survives a crash. A failed write leaves the previous
//! cursor intact — the caller then keeps the cursor unadvanced and
//! audits `ssh_cursor_write_failed`.
//!
//! The file is untrusted input on read: a cursor that is empty, too
//! long, or contains whitespace or control bytes is `Corrupt`, never
//! repaired by guessing.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Mode for the cursor file itself (owner read/write only).
pub const CURSOR_FILE_MODE: u32 = 0o600;
/// Mode for the cursor directory when this process creates it.
pub const CURSOR_DIR_MODE: u32 = 0o700;
/// Maximum accepted cursor length in bytes. A real `__CURSOR` is about
/// 100 bytes; the cap bounds what an attacker-influenced file can cost.
pub const CURSOR_MAX_BYTES: usize = 1024;

/// Outcome of reading the cursor file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorLoad {
    /// No cursor file exists (first run, or the file was removed).
    Missing,
    /// A validated cursor.
    Loaded(String),
    /// The file exists but cannot be read, or its content is not a
    /// single valid cursor token. Never repaired by guessing.
    Corrupt,
}

/// The daemon-owned cursor file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorStore {
    path: PathBuf,
}

impl CursorStore {
    /// Creates a store handle. No I/O happens here; the path is used
    /// on the first [`Self::load`] or [`Self::store`].
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The cursor file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and validates the cursor.
    ///
    /// A read failure other than "not found" is reported as
    /// [`CursorLoad::Corrupt`]: an unreadable cursor is unusable, and
    /// pretending it is missing would hide the failure from the audit
    /// stream. The caller emits `ssh_cursor_corrupt` and reseeds.
    pub fn load(&self) -> CursorLoad {
        match fs::read(&self.path) {
            Ok(bytes) => match validate_bytes(&bytes) {
                Some(cursor) => CursorLoad::Loaded(cursor),
                None => CursorLoad::Corrupt,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CursorLoad::Missing,
            Err(_) => CursorLoad::Corrupt,
        }
    }

    /// Atomically replaces the cursor: temp file + `fsync` + rename +
    /// directory `fsync`. On any failure the previous cursor is left
    /// untouched and the temp file is removed.
    pub fn store(&self, cursor: &str) -> std::io::Result<()> {
        if validate_str(cursor).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid cursor",
            ));
        }
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        fs::create_dir_all(&dir)?;
        restrict_dir(&dir);

        let file_name = match self.path.file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid cursor path",
                ))
            }
        };
        let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));

        let written = (|| -> std::io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(CURSOR_FILE_MODE);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(cursor.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &self.path)?;
            if let Ok(directory) = fs::File::open(&dir) {
                let _ = directory.sync_all();
            }
            Ok(())
        })();

        match written {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

/// Removes the cursor file. Used after a corrupt read, so the next
/// cycle reseeds from an empty state instead of re-reading garbage.
pub fn discard(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Narrows an existing directory to 0700 where the platform allows it.
/// Never recurses and never fails the caller: the file mode is the
/// control that matters, the directory mode is defence in depth.
fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            let mut perms = meta.permissions();
            if perms.mode() & 0o077 != 0 {
                perms.set_mode(CURSOR_DIR_MODE);
                let _ = fs::set_permissions(dir, perms);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Validates the raw file bytes: one cursor token plus an optional
/// trailing newline. Anything else is corrupt.
fn validate_bytes(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    validate_str(trimmed)
}

/// Validates one cursor token. Deliberately strict: printable ASCII,
/// no whitespace, bounded length. A cursor is passed to `journalctl`
/// as part of an argv element, so whitespace or control bytes must
/// never survive.
pub fn validate_str(text: &str) -> Option<String> {
    if text.is_empty() || text.len() > CURSOR_MAX_BYTES {
        return None;
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'\n' && b != b'\r')
    {
        return None;
    }
    Some(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "retris_cursor_{tag}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_file_is_missing() {
        let dir = temp_dir("missing");
        let store = CursorStore::new(dir.join("cursor"));
        assert_eq!(store.load(), CursorLoad::Missing);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_then_load_round_trip_with_mode_0600() {
        let dir = temp_dir("round");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        store.store("s=abc;i=1;b=def").unwrap();
        assert_eq!(
            store.load(),
            CursorLoad::Loaded("s=abc;i=1;b=def".to_string())
        );
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, CURSOR_FILE_MODE);
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, "s=abc;i=1;b=def\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_replaces_previous_cursor_atomically() {
        let dir = temp_dir("replace");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        store.store("first").unwrap();
        store.store("second").unwrap();
        assert_eq!(store.load(), CursorLoad::Loaded("second".to_string()));
        // No temp file survives a successful write.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "temp file left behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_and_whitespace_and_control_are_corrupt() {
        let dir = temp_dir("corrupt");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        for bad in ["", "\n", "a b", "a\tb", "a\u{7}b"] {
            fs::write(&path, bad).unwrap();
            assert_eq!(store.load(), CursorLoad::Corrupt, "{bad:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlong_cursor_is_corrupt() {
        let dir = temp_dir("overlong");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        fs::write(&path, "x".repeat(CURSOR_MAX_BYTES + 1)).unwrap();
        assert_eq!(store.load(), CursorLoad::Corrupt);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trailing_newline_is_accepted() {
        let dir = temp_dir("newline");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        fs::write(&path, "abc\n").unwrap();
        assert_eq!(store.load(), CursorLoad::Loaded("abc".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_rejects_invalid_cursor() {
        let dir = temp_dir("reject");
        let store = CursorStore::new(dir.join("cursor"));
        assert!(store.store("").is_err());
        assert!(store.store("has space").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unwritable_target_leaves_previous_value() {
        let dir = temp_dir("unwritable");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        store.store("keep").unwrap();
        let mut perms = fs::metadata(&dir).unwrap().permissions();
        perms.set_mode(0o500);
        fs::set_permissions(&dir, perms).unwrap();
        // Root ignores directory permissions; skip the assertion there.
        if fs::metadata(&path).unwrap().uid() != 0 {
            assert!(store.store("new").is_err());
            let mut perms = fs::metadata(&dir).unwrap().permissions();
            perms.set_mode(0o700);
            fs::set_permissions(&dir, perms).unwrap();
            assert_eq!(store.load(), CursorLoad::Loaded("keep".to_string()));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discard_removes_the_file() {
        let dir = temp_dir("discard");
        let path = dir.join("cursor");
        let store = CursorStore::new(&path);
        store.store("gone").unwrap();
        discard(&path);
        assert_eq!(store.load(), CursorLoad::Missing);
        let _ = fs::remove_dir_all(&dir);
    }
}
