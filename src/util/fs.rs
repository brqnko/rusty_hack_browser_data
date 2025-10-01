use log::debug;
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(target_os = "windows")]
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

use crate::error::{HackBrowserDataError, Result};
use walkdir::WalkDir;
use zip::CompressionMethod;
use zip::write::FileOptions;

/// Copies a file to the destination path, creating parent directories as needed.
pub fn copy_file<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> Result<()> {
    let src = src.as_ref();
    let dst = dst.as_ref();
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        if dst.is_dir() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }
    match fs::copy(src, dst) {
        Ok(_) => return Ok(()),
        Err(e) => {
            debug!(
                "fs::copy failed from {} to {}: {e}",
                src.display(),
                dst.display()
            );
            // On Windows a common case is that the source DB is locked by the
            // browser process (ERROR_SHARING_VIOLATION / os error 32). Try a
            // fallback that opens the source file with permissive share flags
            // and streams the contents. This mirrors the behavior of the Go
            // implementation which reads locked SQLite files.
            #[cfg(target_os = "windows")]
            {
                if e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied
                {
                    debug!(
                        "attempting windows shared-open fallback for {}",
                        src.display()
                    );
                    return try_copy_windows_shared(src, dst);
                }
            }
            return Err(e.into());
        }
    }
}

/// Recursively copies a directory tree into the destination.
pub fn copy_dir<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> Result<()> {
    let src = src.as_ref();
    let dst = dst.as_ref();
    if !src.exists() {
        return Ok(());
    }
    if dst.exists() {
        fs::remove_dir_all(dst)?;
    }
    for entry in WalkDir::new(src) {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(src).unwrap();
        let target = dst.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("lock")
            {
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Err(e) = fs::copy(path, &target) {
                #[cfg(target_os = "windows")]
                {
                    if e.raw_os_error() == Some(32)
                        || e.kind() == std::io::ErrorKind::PermissionDenied
                    {
                        try_copy_windows_shared(path, &target)?;
                        continue;
                    }
                }
                return Err(e.into());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn try_copy_windows_shared<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> Result<()> {
    use std::io::Read;
    let src = src.as_ref();
    let dst = dst.as_ref();

    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE == 0x7
    const SHARE_MODE: u32 = 0x7;

    debug!(
        "windows shared-open: opening {} with share mode",
        src.display()
    );
    let mut reader = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_MODE)
        .open(src)
        .map_err(|e| {
            debug!(
                "windows shared-open: failed to open source {}: {e}",
                src.display()
            );
            e
        })?;

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    // Ensure destination does not exist (mirrors earlier behavior)
    if dst.exists() {
        if dst.is_dir() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }

    debug!(
        "windows shared-open: opened source {}, streaming to {}",
        src.display(),
        dst.display()
    );
    let mut writer = OpenOptions::new()
        .write(true)
        .create(true)
        .open(dst)
        .map_err(|e| {
            debug!(
                "windows shared-open: failed to create destination {}: {e}",
                dst.display()
            );
            e
        })?;
    let mut buf = Vec::new();
    if let Err(e) = reader.read_to_end(&mut buf) {
        debug!(
            "windows shared-open: read error from {}: {e}",
            src.display()
        );
        return Err(e.into());
    }
    use std::io::Write;
    if let Err(e) = writer.write_all(&buf) {
        debug!("windows shared-open: write error to {}: {e}", dst.display());
        return Err(e.into());
    }
    debug!("windows shared-open: copy succeeded for {}", src.display());
    Ok(())
}

/// Compresses the target directory into a zip archive.
pub fn compress_dir<P: AsRef<Path>>(dir: P) -> Result<()> {
    let dir = dir.as_ref();
    if !dir.exists() {
        return Err(HackBrowserDataError::Message(format!(
            "directory {} does not exist",
            dir.display()
        )));
    }
    if !dir.is_dir() {
        return Err(HackBrowserDataError::Message(format!(
            "{} is not a directory",
            dir.display()
        )));
    }

    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() {
            files.push(path);
        }
    }

    if files.is_empty() {
        return Err(HackBrowserDataError::Message(format!(
            "no files to compress in {}",
            dir.display()
        )));
    }

    let archive_name = default_archive_name(dir);
    let archive_path = dir.join(archive_name);
    if archive_path.exists() {
        fs::remove_file(&archive_path)?;
    }

    let file = File::create(&archive_path)?;
    let mut zip = zip::ZipWriter::new(file);
    let options = FileOptions::default().compression_method(CompressionMethod::Deflated);

    for path in files {
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                HackBrowserDataError::Message(format!(
                    "unable to determine filename for {}",
                    path.display()
                ))
            })?;

        zip.start_file(filename, options)?;

        let mut source = File::open(&path)?;
        io::copy(&mut source, &mut zip)?;
        fs::remove_file(&path)?;
    }

    zip.finish()?;
    Ok(())
}

fn default_archive_name(dir: &Path) -> String {
    dir.file_name()
        .and_then(|name| name.to_str())
        .map(|name| format!("{name}.zip"))
        .unwrap_or_else(|| "archive.zip".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::tempdir;
    use zip::ZipArchive;

    #[test]
    fn compress_dir_creates_archive_and_removes_sources() -> Result<()> {
        let temp = tempdir()?;
        let dir_path = temp.path().join("results");
        fs::create_dir(&dir_path)?;
        let data_path = dir_path.join("data.json");
        fs::write(&data_path, b"hello world")?;

        compress_dir(&dir_path)?;

        assert!(!data_path.exists());
        let archive_path = dir_path.join("results.zip");
        assert!(archive_path.exists());

        let file = File::open(&archive_path)?;
        let mut archive = ZipArchive::new(file)?;
        assert_eq!(archive.len(), 1);
        let mut entry = archive.by_index(0)?;
        let mut contents = String::new();
        entry.read_to_string(&mut contents)?;
        assert_eq!(contents, "hello world");
        Ok(())
    }

    #[test]
    fn compress_dir_empty_directory_errors() {
        let temp = tempdir().unwrap();
        let dir_path = temp.path().join("empty");
        fs::create_dir(&dir_path).unwrap();

        let err = compress_dir(&dir_path).unwrap_err();
        match err {
            HackBrowserDataError::Message(msg) => {
                assert!(msg.contains("no files to compress"));
            }
            _ => panic!("unexpected error variant"),
        }
    }
}
