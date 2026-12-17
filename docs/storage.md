# File storage

The `storage` crate saves and restores the original Protobuf bytes.
The caller validates signatures, checks block order and replays the chain.
The peer currently keeps its ledger in memory. See [peer isolation](deploy.md#peer-isolation).

## File layout

Give each peer a dedicated directory on a filesystem that supports hard links
and directory syncing. For example, after two blocks the directory contains

```text
peer/
├── genesis.bin
└── blocks/
    ├── 00000000000000000001.bin
    └── 00000000000000000002.bin
```

Use `store_genesis` and `restore_genesis` for genesis at height zero.
Use `store_block` and `restore_block` for signed blocks starting at height one.
Block filenames use 20 decimal digits so they sort in height order.
Both block methods reject height zero with `InvalidInput`.
Reading a missing file returns `NotFound`.

## Writes and recovery

1. Create a temporary file beside the destination, for example `genesis.bin.tmp`.
2. Write the bytes and sync the file data.
3. Create a hard link at the final path. Readers can now see the complete file.
   A Unix rename could replace an existing file. The hard link fails with
   `AlreadyExists` and preserves the original bytes.
4. Try to remove the temporary name and sync the parent directory.

Call `Storage::new` once at startup, before any writes. It creates missing
directories and removes **all regular files with a `.tmp` extension** directly
inside the storage directory and `blocks/`. It skips symlinks and directories.
The caller must ensure exclusive access. Storage does not lock the directory.

If a write stops before the hard link is created, startup cleanup allows a retry.
If both names survive a crash, removing the temporary name leaves the final file intact.
A failed cleanup can leave a temporary file that blocks another write until restart.

## Durability limits

Opening or syncing the parent directory can fail after the final file becomes
visible. Check the stored bytes before retrying a failed write.
Initialization does not sync the parents of newly created directories, so a
power loss can still remove those directory entries.
