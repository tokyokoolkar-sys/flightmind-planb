//! Writes envelopes as NDJSON, one JSON object per line.
//!
//! Output goes to `<name>.partial` while it is written, and [`EnvelopeWriter::finish`] renames it
//! to `<name>` once every line is flushed.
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
}

impl EnvelopeWriter {
    /// Creates `<final_path>.partial`. Fails if the partial file already exists.
    pub fn create(final_path: &Path) -> io::Result<EnvelopeWriter> {
        let partial_path = partial_path_of(final_path);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)?;
        Ok(EnvelopeWriter {
            writer: BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
            partial_path,
            final_path: final_path.to_path_buf(),
        })
    }

    /// Writes lines that were already serialised with [`push_line`].
    pub fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.write_all(bytes)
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
