/*
 * Copyright 2026-present ScyllaDB
 * SPDX-License-Identifier: LicenseRef-ScyllaDB-Source-Available-1.1
 */

//! Tantivy's file system directory in a subdirectory of its own, removed with its last clone.

use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::anyhow;
use tantivy::directory::Directory;
use tantivy::directory::DirectoryLock;
use tantivy::directory::FileHandle;
use tantivy::directory::Lock;
use tantivy::directory::MmapDirectory;
use tantivy::directory::WatchCallback;
use tantivy::directory::WatchHandle;
use tantivy::directory::WritePtr;
use tantivy::directory::error::DeleteError;
use tantivy::directory::error::LockError;
use tantivy::directory::error::OpenReadError;
use tantivy::directory::error::OpenWriteError;
use tracing::error;
use uuid::Uuid;

/// `MmapDirectory` whose clones share the files; the last one dropped removes them.
#[derive(Clone, Debug)]
pub(crate) struct DiskDirectory {
    files: MmapDirectory,
    path: Arc<RemovedOnDrop>,
}

#[derive(Debug)]
struct RemovedOnDrop(PathBuf);

impl Drop for RemovedOnDrop {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0) {
            error!(
                "tantivy: failed to remove index directory {}: {err}",
                self.0.display()
            );
        }
    }
}

impl DiskDirectory {
    /// Creates a new subdirectory of `root` and opens it.
    pub(crate) fn create_in(root: &Path) -> anyhow::Result<Self> {
        let path = root.join(Uuid::new_v4().to_string());
        std::fs::create_dir(&path).map_err(|e| {
            anyhow!(
                "tantivy: failed to create index directory {}: {e}",
                path.display()
            )
        })?;
        let path = Arc::new(RemovedOnDrop(path));
        let files = MmapDirectory::open(&path.0).map_err(|e| {
            anyhow!(
                "tantivy: failed to open index directory {}: {e}",
                path.0.display()
            )
        })?;
        Ok(Self { files, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path.0
    }
}

impl Directory for DiskDirectory {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.files.get_file_handle(path)
    }

    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        self.files.delete(path)
    }

    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        self.files.exists(path)
    }

    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        self.files.open_write(path)
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        self.files.atomic_read(path)
    }

    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        self.files.atomic_write(path, data)
    }

    fn sync_directory(&self) -> io::Result<()> {
        self.files.sync_directory()
    }

    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        self.files.acquire_lock(lock)
    }

    fn watch(&self, watch_callback: WatchCallback) -> tantivy::Result<WatchHandle> {
        self.files.watch(watch_callback)
    }
}
