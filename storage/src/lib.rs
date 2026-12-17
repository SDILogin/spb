//! File storage for the original genesis and signed block bytes.
//! The caller validates the data and controls the order of writes.

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions, create_dir_all, hard_link, read_dir, remove_file},
    io::{self, Error, Write},
    path::{Path, PathBuf},
};

use crate::blocks::blocks_dir;

mod blocks;
mod genesis;

/// A dedicated directory for one peer. Only one active instance may own it.
///
/// Writes require a filesystem that supports hard links and directory syncing.
/// If directory syncing fails, the final file may already exist.
pub struct Storage {
    dir: PathBuf,
}

impl Storage {
    /// Creates missing directories and deletes all regular files with a `.tmp`
    /// extension directly inside `dir` and `dir/blocks`.
    ///
    /// Call once at startup, before any writes. Cleanup assumes exclusive access.
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let storage = Storage { dir: dir.into() };
        let blocks_dir = blocks_dir(&storage.dir);
        create_dir_all(&blocks_dir)?;
        delete_tmp_files(&storage.dir)?;
        delete_tmp_files(blocks_dir.as_path())?;
        Ok(storage)
    }
}

fn delete_tmp_files(dir: &Path) -> io::Result<()> {
    let dir = read_dir(dir)?;
    for dir_entry_result in dir {
        let entry = dir_entry_result?;
        let path = entry.path();
        let is_file = entry.file_type()?.is_file();
        if path.extension() == Some(OsStr::new("tmp")) && is_file {
            remove_file(path)?
        }
    }
    Ok(())
}

fn write_bytes_to_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp_file_path = path.with_added_extension("tmp");
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_file_path)?;

    let tmp_file_write_result = write_to_tmp_file(&mut tmp_file, &tmp_file_path, path, bytes);

    let _ = remove_file(&tmp_file_path);

    tmp_file_write_result?;

    let Some(parent_dir_path) = path.parent() else {
        let path_display = path.display();
        return Err(Error::new(
            io::ErrorKind::InvalidInput,
            format!("Failed to get a parent dir of the {path_display}"),
        ));
    };
    let parent_dir = File::open(parent_dir_path)?;
    parent_dir.sync_all()
}

fn write_to_tmp_file(
    tmp_file: &mut File,
    tmp_file_path: &Path,
    target_file_path: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    tmp_file.write_all(bytes)?;
    tmp_file.sync_data()?;

    // A hard link publishes the complete file without replacing an existing block or genesis.
    hard_link(tmp_file_path, target_file_path)
}
