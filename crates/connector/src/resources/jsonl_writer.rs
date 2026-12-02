//! Dispatcher-owned JSONL writer with optional size-based rotation.
use super::{DispatcherResources, FileView};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
};

const DEFAULT_ROTATED_FILES: usize = 5;

#[derive(Debug, Clone, Copy)]
pub(crate) struct JsonlRotation {
    pub(crate) max_bytes: u64,
    pub(crate) max_files: usize,
}

impl JsonlRotation {
    pub(crate) fn from_config(max_bytes: Option<u64>, max_files: Option<usize>) -> Option<Self> {
        let max_bytes = max_bytes?;
        Some(Self {
            max_bytes,
            max_files: max_files.unwrap_or(DEFAULT_ROTATED_FILES),
        })
    }
}

pub(crate) struct JsonlWriter {
    file: Option<FileView>,
    resources: DispatcherResources,
    path: PathBuf,
    rotation: Option<JsonlRotation>,
    bytes_written: u64,
}

impl std::fmt::Debug for JsonlWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonlWriter")
            .field("path", &self.path)
            .field("rotation", &self.rotation)
            .field("bytes_written", &self.bytes_written)
            .finish_non_exhaustive()
    }
}

impl JsonlWriter {
    pub(crate) fn new(
        file: FileView,
        resources: DispatcherResources,
        path: PathBuf,
        rotation: Option<JsonlRotation>,
    ) -> io::Result<Self> {
        let bytes_written = file.metadata()?.len();
        Ok(Self {
            file: Some(file),
            resources,
            path,
            rotation,
            bytes_written,
        })
    }

    fn rotate(&mut self, rotation: JsonlRotation) -> io::Result<()> {
        // Drop and retire the original OS handle before renaming so rotation
        // works on Windows and preserves DispatcherResources quota accounting.
        drop(self.file.take());
        self.resources.retire_files(false)?;

        for index in (1..=rotation.max_files).rev() {
            let src = if index == 1 {
                self.path.clone()
            } else {
                rotated_path(&self.path, index - 1)
            };
            let dst = rotated_path(&self.path, index);
            if index == rotation.max_files && dst.exists() {
                let _ = std::fs::remove_file(&dst);
            }
            if src.exists() {
                std::fs::rename(&src, &dst)?;
            }
        }

        let reopened = self.resources.open(|| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)
        })?;
        self.file = Some(reopened);
        self.bytes_written = 0;
        Ok(())
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

impl Write for JsonlWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("jsonl sink writer has no open file"))?;
        let written = file.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.flush()?;
        }
        if let Some(rotation) = self.rotation {
            if self.bytes_written >= rotation.max_bytes {
                self.rotate(rotation)?;
            }
        }
        Ok(())
    }
}
