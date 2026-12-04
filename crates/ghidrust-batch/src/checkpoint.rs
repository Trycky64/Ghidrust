//! Append-only checkpoint file for resumable batch decompilation.
//!
//! Format: one hex address per line. On resume, all listed addresses are skipped.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Manages an append-only checkpoint file.
pub struct Checkpoint {
    path: PathBuf,
    completed: HashSet<u64>,
    writer: Option<File>,
}

impl Checkpoint {
    /// Create a new checkpoint (no file yet).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            completed: HashSet::new(),
            writer: None,
        }
    }

    /// Create a no-op checkpoint that doesn't write to disk.
    pub fn none() -> Self {
        Self {
            path: PathBuf::new(),
            completed: HashSet::new(),
            writer: None,
        }
    }

    /// Load existing checkpoint from disk. Returns the set of completed addresses.
    pub fn load(&mut self) -> io::Result<usize> {
        if !self.path.exists() {
            return Ok(0);
        }
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        self.completed.clear();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(addr) = u64::from_str_radix(trimmed.trim_start_matches("0x"), 16) {
                self.completed.insert(addr);
            }
        }
        Ok(self.completed.len())
    }

    /// Open the checkpoint file for appending.
    pub fn open_for_append(&mut self) -> io::Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.writer = Some(file);
        Ok(())
    }

    /// Record a completed function address.
    pub fn record(&mut self, addr: u64) -> io::Result<()> {
        self.completed.insert(addr);
        if let Some(ref mut w) = self.writer {
            writeln!(w, "{addr:016x}")?;
            w.flush()?;
        }
        Ok(())
    }

    /// Check if an address was already completed.
    pub fn is_completed(&self, addr: u64) -> bool {
        self.completed.contains(&addr)
    }

    /// Number of completed functions.
    pub fn completed_count(&self) -> usize {
        self.completed.len()
    }

    /// Path to the checkpoint file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ckpt.txt");

        let mut ckpt = Checkpoint::new(&path);
        ckpt.open_for_append().unwrap();
        ckpt.record(0x1000).unwrap();
        ckpt.record(0x2000).unwrap();
        assert!(ckpt.is_completed(0x1000));
        assert!(!ckpt.is_completed(0x3000));
        drop(ckpt);

        let mut ckpt2 = Checkpoint::new(&path);
        let n = ckpt2.load().unwrap();
        assert_eq!(n, 2);
        assert!(ckpt2.is_completed(0x1000));
        assert!(ckpt2.is_completed(0x2000));
    }
}
