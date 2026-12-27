//! Safe file output shared by configuration commands.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};

/// One output file with its resolved destination and contents.
pub struct OutputFile {
    /// Destination path.
    pub path: PathBuf,
    /// UTF-8 file contents.
    pub contents: String,
}

impl OutputFile {
    /// Build an output entry.
    pub fn new(path: impl Into<PathBuf>, contents: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            contents: contents.into(),
        }
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

trait FsOps {
    fn hard_link(&self, src: &Path, dst: &Path) -> io::Result<()>;
    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
}

struct RealFs;

impl FsOps for RealFs {
    fn hard_link(&self, src: &Path, dst: &Path) -> io::Result<()> {
        fs::hard_link(src, dst)
    }

    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()> {
        fs::rename(src, dst)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

struct Entry {
    target: PathBuf,
    existed: bool,
    temp: PathBuf,
    backup: Option<PathBuf>,
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn next_temp_path(parent: &Path, target: &Path, tag: &str) -> PathBuf {
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("output");
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{stem}.{}.{}.{tag}", std::process::id(), sequence))
}

fn inspect_target(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                bail!("output path is a directory: {}", path.display());
            }
            if !meta.is_file() {
                bail!("output path is not a regular file: {}", path.display());
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

fn create_temp(parent: &Path, target: &Path, contents: &str) -> Result<PathBuf> {
    for _ in 0..1024 {
        let candidate = next_temp_path(parent, target, "tmp");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(mut file) => {
                let prepare = (|| -> Result<()> {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(fs::Permissions::from_mode(0o600))
                            .with_context(|| {
                                format!("failed to set permissions on {}", target.display())
                            })?;
                    }
                    file.write_all(contents.as_bytes())
                        .and_then(|()| file.flush())
                        .with_context(|| format!("failed to write {}", target.display()))?;
                    Ok(())
                })();
                if let Err(error) = prepare {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to create temporary file for {}", target.display())
                });
            }
        }
    }
    bail!(
        "failed to allocate a temporary file for {}",
        target.display()
    )
}

fn create_backup(ops: &dyn FsOps, target: &Path) -> io::Result<PathBuf> {
    let parent = parent_dir(target);
    for _ in 0..1024 {
        let backup = next_temp_path(parent, target, "bak");
        match ops.hard_link(target, &backup) {
            Ok(()) => return Ok(backup),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate a backup name",
    ))
}

/// Write all files, refusing to replace existing paths unless `force` is set.
///
/// Preflight checks every destination before anything is created. Temporary
/// files live beside their targets and are written with mode `0600` on Unix
/// regardless of the mode of any file being replaced. Existing targets are
/// backed up with a same-directory hard link before an atomic rename, so the
/// target never disappears; a non-overwrite write hard-links the temporary
/// file into place so a concurrent writer cannot be clobbered. Install failures roll
/// back already-installed files on a best-effort basis. If restoring a target
/// from its backup fails, that backup is preserved and its path is reported.
/// After installation, cleanup errors return `Err` without reverting the outputs.
///
/// Multiple files are not a filesystem transaction: each file replacement is
/// atomic, but a mid-list failure can leave a target restored or, when restore
/// itself fails, preserve a backup for manual recovery. On Windows every
/// written file inherits the parent directory ACL and a warning is emitted.
pub fn write_files(files: Vec<OutputFile>, force: bool) -> Result<()> {
    write_files_with(files, force, &RealFs)
}

fn write_files_with(files: Vec<OutputFile>, force: bool, ops: &dyn FsOps) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }

    let mut checked_parents: Vec<PathBuf> = Vec::new();
    let mut existed_flags = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        if file.path.as_os_str().is_empty() {
            bail!("output path must not be empty");
        }
        if files[..index].iter().any(|other| other.path == file.path) {
            bail!("duplicate output path: {}", file.path.display());
        }
        let parent = parent_dir(&file.path);
        if !checked_parents
            .iter()
            .any(|checked| checked.as_path() == parent)
        {
            let parent_meta = fs::metadata(parent).with_context(|| {
                format!("failed to inspect output directory {}", parent.display())
            })?;
            if !parent_meta.is_dir() {
                bail!("output directory is not a directory: {}", parent.display());
            }
            checked_parents.push(parent.to_path_buf());
        }
        let existed = inspect_target(&file.path)?;
        if existed && !force {
            bail!(
                "{} already exists; pass --force to overwrite it",
                file.path.display()
            );
        }
        existed_flags.push(existed);
    }

    let mut entries: Vec<Entry> = Vec::with_capacity(files.len());
    for (file, existed) in files.into_iter().zip(existed_flags) {
        let parent = parent_dir(&file.path);
        match create_temp(parent, &file.path, &file.contents) {
            Ok(temp) => entries.push(Entry {
                target: file.path,
                existed,
                temp,
                backup: None,
            }),
            Err(error) => {
                for entry in &entries {
                    let _ = ops.remove_file(&entry.temp);
                }
                return Err(error);
            }
        }
    }

    for (index, entry) in entries.iter_mut().enumerate() {
        if let Err(error) = install(entry, ops) {
            return rollback(&entries, index, ops, error);
        }
    }
    cleanup_installed(&entries, ops)
}

fn install(entry: &mut Entry, ops: &dyn FsOps) -> Result<()> {
    let result = if entry.existed {
        entry.backup = Some(
            create_backup(ops, &entry.target)
                .with_context(|| format!("failed to back up {}", entry.target.display()))?,
        );
        ops.rename(&entry.temp, &entry.target)
    } else {
        let result = ops.hard_link(&entry.temp, &entry.target);
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
        {
            bail!(
                "{} already exists; pass --force to overwrite it",
                entry.target.display()
            );
        }
        result
    };
    result.with_context(|| format!("failed to write {}", entry.target.display()))
}

fn rollback(entries: &[Entry], failed: usize, ops: &dyn FsOps, error: anyhow::Error) -> Result<()> {
    let mut rollback_errors = Vec::new();
    if let Some(backup) = &entries[failed].backup
        && let Err(remove_error) = ops.remove_file(backup)
        && remove_error.kind() != io::ErrorKind::NotFound
    {
        rollback_errors.push(format!(
            "failed to remove backup {} after write failure: {}",
            backup.display(),
            remove_error
        ));
    }
    for entry in entries[..failed].iter().rev() {
        if let Some(backup) = &entry.backup {
            match ops.rename(backup, &entry.target) {
                Ok(()) => {}
                Err(restore_error) => rollback_errors.push(format!(
                    "failed to restore {} from backup {}: {}; backup preserved",
                    entry.target.display(),
                    backup.display(),
                    restore_error
                )),
            }
        } else {
            match ops.remove_file(&entry.target) {
                Ok(()) => {}
                Err(remove_error) if remove_error.kind() == io::ErrorKind::NotFound => {}
                Err(remove_error) => rollback_errors.push(format!(
                    "failed to remove {} during rollback: {}",
                    entry.target.display(),
                    remove_error
                )),
            }
        }
    }
    cleanup_temps(entries, ops, &mut rollback_errors);
    if rollback_errors.is_empty() {
        return Err(error);
    }
    Err(anyhow!(
        "{error:#}; rollback issues: {}",
        rollback_errors.join("; ")
    ))
}

fn cleanup_installed(entries: &[Entry], ops: &dyn FsOps) -> Result<()> {
    let mut cleanup_errors = Vec::new();
    #[cfg(not(unix))]
    for entry in entries {
        eprintln!(
            "warning: {} permissions are inherited from the parent directory ACL",
            entry.target.display()
        );
    }

    for entry in entries {
        if let Some(backup) = entry.backup.as_deref()
            && let Err(error) = ops.remove_file(backup)
            && error.kind() != io::ErrorKind::NotFound
        {
            cleanup_errors.push(format!(
                "failed to remove backup {}: {}",
                backup.display(),
                error
            ));
        }
    }
    cleanup_temps(entries, ops, &mut cleanup_errors);
    if cleanup_errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(
            "wrote output files but failed to clean up: {}",
            cleanup_errors.join("; ")
        ))
    }
}

fn cleanup_temps(entries: &[Entry], ops: &dyn FsOps, cleanup_errors: &mut Vec<String>) {
    for entry in entries {
        if let Err(error) = ops.remove_file(&entry.temp)
            && error.kind() != io::ErrorKind::NotFound
        {
            cleanup_errors.push(format!(
                "failed to remove temporary file {}: {}",
                entry.temp.display(),
                error
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("xun-output-{name}-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }

        fn entries(&self) -> Vec<PathBuf> {
            let mut entries: Vec<PathBuf> = fs::read_dir(&self.path)
                .expect("read temp dir")
                .map(|entry| entry.expect("entry").file_name().into())
                .collect();
            entries.sort();
            entries
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FaultyFs {
        fail_cleanup: bool,
        fail_rename_calls: Vec<u64>,
        rename_calls: AtomicU64,
    }

    impl FaultyFs {
        fn new(fail_rename_calls: &[u64]) -> Self {
            Self {
                fail_cleanup: false,
                fail_rename_calls: fail_rename_calls.to_vec(),
                rename_calls: AtomicU64::new(0),
            }
        }
    }

    impl FsOps for FaultyFs {
        fn hard_link(&self, src: &Path, dst: &Path) -> io::Result<()> {
            fs::hard_link(src, dst)
        }

        fn rename(&self, src: &Path, dst: &Path) -> io::Result<()> {
            let call = self.rename_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_rename_calls.contains(&call) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("injected rename failure #{call}"),
                ));
            }
            fs::rename(src, dst)
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            if self.fail_cleanup && path.exists() {
                return Err(io::Error::other("injected cleanup failure"));
            }
            fs::remove_file(path)
        }
    }

    #[test]
    fn cleanup_failures_leave_replaced_and_new_outputs_installed() {
        let dir = TempDir::new("cleanup");
        let first = dir.file("first.json");
        let second = dir.file("second.json");
        fs::write(&first, "old").unwrap();
        let ops = FaultyFs {
            fail_cleanup: true,
            ..FaultyFs::new(&[])
        };
        let error = write_files_with(
            vec![
                OutputFile::new(&first, "replaced"),
                OutputFile::new(&second, "new"),
            ],
            true,
            &ops,
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(
            message.starts_with("wrote output files but failed to clean up:"),
            "{message}"
        );
        assert!(message.contains("failed to remove backup"), "{message}");
        assert!(
            message.contains("failed to remove temporary file"),
            "{message}"
        );
        assert_eq!(fs::read_to_string(first).unwrap(), "replaced");
        assert_eq!(fs::read_to_string(second).unwrap(), "new");
        assert_eq!(dir.entries().len(), 4);
    }

    #[test]
    fn failed_replacement_rolls_back_new_output_and_removes_temps() {
        let dir = TempDir::new("new-before-failure");
        let first = dir.file("first.json");
        let second = dir.file("second.json");
        fs::write(&second, "old").unwrap();
        write_files_with(
            vec![
                OutputFile::new(first, "new"),
                OutputFile::new(&second, "replacement"),
            ],
            true,
            &FaultyFs::new(&[1]),
        )
        .unwrap_err();
        assert_eq!(fs::read_to_string(second).unwrap(), "old");
        assert_eq!(dir.entries(), vec![PathBuf::from("second.json")]);
    }

    #[test]
    fn midway_failure_rolls_back_installed_files() {
        let dir = TempDir::new("midway");
        let first = dir.file("first.json");
        let second = dir.file("second.json");
        fs::write(&first, "old-first").unwrap();
        fs::write(&second, "old-second").unwrap();

        let ops = FaultyFs::new(&[2]);
        let error = write_files_with(
            vec![
                OutputFile::new(first.clone(), "new-first"),
                OutputFile::new(second.clone(), "new-second"),
            ],
            true,
            &ops,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("injected rename failure #2"));
        assert_eq!(fs::read_to_string(&first).unwrap(), "old-first");
        assert_eq!(fs::read_to_string(&second).unwrap(), "old-second");
        assert_eq!(
            dir.entries(),
            vec![PathBuf::from("first.json"), PathBuf::from("second.json")]
        );
    }

    #[test]
    fn restore_failure_preserves_backup_and_reports_it() {
        let dir = TempDir::new("restore-failure");
        let first = dir.file("first.json");
        let second = dir.file("second.json");
        fs::write(&first, "old-first").unwrap();
        fs::write(&second, "old-second").unwrap();

        let ops = FaultyFs::new(&[2, 3]);
        let error = write_files_with(
            vec![
                OutputFile::new(first.clone(), "new-first"),
                OutputFile::new(second.clone(), "new-second"),
            ],
            true,
            &ops,
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("backup preserved"), "{message}");
        assert_eq!(fs::read_to_string(&first).unwrap(), "new-first");
        assert_eq!(fs::read_to_string(&second).unwrap(), "old-second");

        let backups: Vec<PathBuf> = dir
            .entries()
            .into_iter()
            .filter(|name| {
                let name = name.to_str().unwrap_or_default();
                name != "first.json" && name != "second.json"
            })
            .map(|name| dir.path.join(name))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), "old-first");
        assert!(
            message.contains(&backups[0].display().to_string()),
            "{message}"
        );
    }
}
