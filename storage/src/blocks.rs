use std::{
    io,
    path::{Path, PathBuf},
};

use crate::{Storage, write_bytes_to_file};

impl Storage {
    /// Stores the signed block bytes without replacing an existing block.
    ///
    /// Height zero returns `InvalidInput`. An existing block or temporary file
    /// at this height returns `AlreadyExists`.
    pub fn store_block(&self, height: u64, block_bytes: &[u8]) -> io::Result<()> {
        if height < 1 {
            return io::Result::Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "height must be at least 1. Use store_genesis to store genesis",
            ));
        }
        let path = block_file_path(&self.dir, height);

        write_bytes_to_file(&path, block_bytes)
    }

    /// Reads the original block bytes. Height zero returns `InvalidInput`,
    /// and a missing block returns `NotFound`.
    pub fn restore_block(&self, height: u64) -> io::Result<Vec<u8>> {
        if height < 1 {
            return io::Result::Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "height must be at least 1. Use restore_genesis to restore genesis",
            ));
        }
        let path = block_file_path(&self.dir, height);
        std::fs::read(path)
    }
}

pub(crate) fn blocks_dir(dir: &Path) -> PathBuf {
    dir.join("blocks")
}

fn block_file_path(dir: &Path, height: u64) -> PathBuf {
    blocks_dir(dir).join(format!("{height:020}.bin"))
}
