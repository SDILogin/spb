use std::{fs, io::ErrorKind};

use storage::Storage;
use tempfile::tempdir;

#[test]
fn new_creates_the_storage_and_blocks_directories() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("peer");
    Storage::new(&root).unwrap();
    assert!(root.join("blocks").is_dir());
}

#[test]
fn genesis_and_blocks_keep_their_bytes_after_reopening() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    {
        let storage = Storage::new(root).unwrap();
        storage.store_genesis(b"genesis").unwrap();
        storage.store_block(1, &[0, 255]).unwrap();
        storage.store_block(2, b"second").unwrap();
    }

    let storage = Storage::new(root).unwrap();
    assert_eq!(storage.restore_genesis().unwrap(), b"genesis");
    assert_eq!(storage.restore_block(1).unwrap(), [0, 255]);
    assert_eq!(storage.restore_block(2).unwrap(), b"second");
}

#[test]
fn writes_use_padded_heights_and_leave_no_temporary_files() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let storage = Storage::new(root).unwrap();
    storage.store_genesis(b"genesis").unwrap();
    storage.store_block(42, b"block").unwrap();

    assert_eq!(fs::read(root.join("genesis.bin")).unwrap(), b"genesis");
    let block = root.join("blocks/00000000000000000042.bin");
    assert_eq!(fs::read(&block).unwrap(), b"block");
    assert!(!root.join("genesis.bin.tmp").exists());
    assert!(!block.with_added_extension("tmp").exists());
}

#[test]
fn duplicate_genesis_preserves_the_original_and_removes_the_temporary_file() {
    let temp = tempdir().unwrap();
    let storage = Storage::new(temp.path()).unwrap();
    storage.store_genesis(b"original").unwrap();

    let error = storage.store_genesis(b"replacement").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert_eq!(storage.restore_genesis().unwrap(), b"original");
    assert!(!temp.path().join("genesis.bin.tmp").exists());
}

#[test]
fn duplicate_height_preserves_the_original_and_removes_the_temporary_file() {
    let temp = tempdir().unwrap();
    let storage = Storage::new(temp.path()).unwrap();
    storage.store_block(1, b"original").unwrap();

    let error = storage.store_block(1, b"replacement").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert_eq!(storage.restore_block(1).unwrap(), b"original");
    assert!(
        !temp
            .path()
            .join("blocks/00000000000000000001.bin.tmp")
            .exists()
    );
}

#[test]
fn block_operations_reject_height_zero() {
    let temp = tempdir().unwrap();
    let storage = Storage::new(temp.path()).unwrap();
    assert_eq!(
        storage.store_block(0, b"block").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        storage.restore_block(0).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn missing_genesis_and_block_return_not_found() {
    let temp = tempdir().unwrap();
    let storage = Storage::new(temp.path()).unwrap();
    assert_eq!(
        storage.restore_genesis().unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        storage.restore_block(1).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn startup_removes_incomplete_writes_and_allows_retry() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("blocks")).unwrap();
    fs::write(root.join("genesis.bin.tmp"), b"partial").unwrap();
    fs::write(root.join("blocks/00000000000000000001.bin.tmp"), b"partial").unwrap();

    let storage = Storage::new(root).unwrap();
    storage.store_genesis(b"genesis").unwrap();
    storage.store_block(1, b"block").unwrap();
    assert_eq!(storage.restore_genesis().unwrap(), b"genesis");
    assert_eq!(storage.restore_block(1).unwrap(), b"block");
}

#[test]
fn failed_creation_leaves_an_existing_temporary_file_untouched() {
    let temp = tempdir().unwrap();
    let storage = Storage::new(temp.path()).unwrap();
    let path = temp.path().join("genesis.bin.tmp");
    fs::write(&path, b"existing").unwrap();

    let error = storage.store_genesis(b"new").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(path).unwrap(), b"existing");
    assert!(!temp.path().join("genesis.bin").exists());
}

#[cfg(unix)]
#[test]
fn startup_preserves_directories_and_symlinks_with_tmp_extensions() {
    let temp = tempdir().unwrap();
    let directory = temp.path().join("directory.tmp");
    let link = temp.path().join("link.tmp");
    fs::create_dir(&directory).unwrap();
    let target = temp.path().join("target");
    fs::write(&target, b"original").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    Storage::new(temp.path()).unwrap();
    assert!(directory.is_dir());
    assert_eq!(fs::read_link(link).unwrap(), target);
}
