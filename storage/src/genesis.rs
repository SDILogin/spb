use std::{
    io,
    path::{Path, PathBuf},
};

use crate::{Storage, write_bytes_to_file};

impl Storage {
    /// Stores the genesis bytes once. An existing genesis or temporary file
    /// returns `AlreadyExists`.
    pub fn store_genesis(&self, genesis_bytes: &[u8]) -> io::Result<()> {
        let path = genesis_file_path(&self.dir);

        write_bytes_to_file(&path, genesis_bytes)
    }

    /// Reads the original genesis bytes. A missing genesis returns `NotFound`.
    pub fn restore_genesis(&self) -> io::Result<Vec<u8>> {
        let path = genesis_file_path(&self.dir);
        std::fs::read(path)
    }
}

fn genesis_file_path(dir: &Path) -> PathBuf {
    dir.join("genesis.bin")
}
