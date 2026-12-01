//! Writes envelopes as NDJSON, one JSON object per line.
//!
//! Output goes to `<name>.partial` while it is written, and [`EnvelopeWriter::finish`] renames it
//! to `<name>` once every line is flushed.
//!
//! A byte budget bounds the file (ADR-001 addendum 8). A line is written only when it fits whole
//! under the budget. After the first line that does not fit, the writer takes no more lines.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::envelope::Envelope;

const PARTIAL_SUFFIX: &str = ".partial";

/// Write buffer size. Lines are written one at a time, so a large buffer saves many small writes.
const WRITE_BUFFER_BYTES: usize = 1 << 20;

pub struct EnvelopeWriter {
    writer: BufWriter<File>,
    partial_path: PathBuf,
    final_path: PathBuf,
    /// Largest size in bytes the file may reach.
    max_bytes: u64,
    /// Bytes of the lines written so far, newlines included.
    bytes_written: u64,
    /// Set by the first line that does not fit. No line is written after it.
    full: bool,
    /// The frame of the first line that was refused, or None when every line fit.
    refused_at_frame: Option<u64>,
}

impl EnvelopeWriter {
    /// Creates `<final_path>.partial`. Fails if the partial file already exists.
    pub fn create(final_path: &Path, max_bytes: u64) -> io::Result<EnvelopeWriter> {
        let partial_path = partial_path_of(final_path);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)?;
        Ok(EnvelopeWriter {
            writer: BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
            partial_path,
            final_path: final_path.to_path_buf(),
            max_bytes,
            bytes_written: 0,
            full: false,
            refused_at_frame: None,
        })
    }

    /// Writes one line that was already serialised with [`push_line`], when it fits whole under
    /// the byte budget. Returns `Ok(false)` when it does not fit. `frame` is the frame the line
    /// belongs to, and it is recorded when the line is the first refused one.
    pub fn write_line(&mut self, bytes: &[u8], frame: u64) -> io::Result<bool> {
        if !self.full {
            let fits = u64::try_from(bytes.len())
                .ok()
                .and_then(|len| self.bytes_written.checked_add(len))
                .filter(|total| *total <= self.max_bytes);
            if let Some(total) = fits {
                self.writer.write_all(bytes)?;
                self.bytes_written = total;
                return Ok(true);
            }
        }
        self.full = true;
        if self.refused_at_frame.is_none() {
            self.refused_at_frame = Some(frame);
        }
        Ok(false)
    }

    /// Bytes of the lines written so far. After `finish`, this is the size of the final file.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// The frame of the first line refused by the byte budget, or None when none was refused.
    pub fn refused_at_frame(&self) -> Option<u64> {
        self.refused_at_frame
    }

    /// Flushes the file and renames it from `<name>.partial` to `<name>`.
    pub fn finish(self) -> io::Result<()> {
        let mut writer = self.writer;
        writer.flush()?;
        let file = writer.into_inner().map_err(|err| err.into_error())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&self.partial_path, &self.final_path)
    }
}

/// The name a file is written under until it is complete: `<final_path>.partial`.
pub fn partial_path_of(final_path: &Path) -> PathBuf {
    let mut partial = final_path.as_os_str().to_os_string();
    partial.push(PARTIAL_SUFFIX);
    PathBuf::from(partial)
}

/// Appends `envelope` as one JSON line, followed by a newline.
pub fn push_line(buf: &mut Vec<u8>, envelope: &Envelope) -> serde_json::Result<()> {
    serde_json::to_writer(&mut *buf, envelope)?;
    buf.push(b'\n');
    Ok(())
}
