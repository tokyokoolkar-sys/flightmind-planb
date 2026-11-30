//! Writes frames to a classic pcap file.
//!
//! Output goes to `<name>.partial` while it is written, and [`PcapOut::finish`] renames it to
//! `<name>` once every record is flushed.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::frame::{FileHeader, Frame};

const PARTIAL_SUFFIX: &str = ".partial";
const MAGIC_MICROSECOND: u32 = 0xa1b2_c3d4;
const MAGIC_NANOSECOND: u32 = 0xa1b2_3c4d;
const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_MICRO: u64 = 1_000;

pub struct PcapOut {
    writer: BufWriter<File>,
    header: FileHeader,
    partial_path: PathBuf,
    final_path: PathBuf,
}

impl PcapOut {
    /// Creates `<final_path>.partial` and writes the global header. Fails if the partial file
    /// already exists.
    pub fn create(final_path: &Path, header: &FileHeader) -> io::Result<PcapOut> {
        let mut partial = final_path.as_os_str().to_os_string();
        partial.push(PARTIAL_SUFFIX);
        let partial_path = PathBuf::from(partial);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)?;
        let mut writer = BufWriter::new(file);
        write_global_header(&mut writer, header)?;
        Ok(PcapOut {
            writer,
            header: header.clone(),
            partial_path,
            final_path: final_path.to_path_buf(),
        })
    }

    /// Writes one record. Its bytes and timestamp are written as given, in the file's byte order.
    pub fn write_frame(&mut self, frame: &Frame) -> io::Result<()> {
        let (ts_sec, ts_frac) = split_timestamp(frame.ts_ns, self.header.nanosecond)?;
        let caplen = u32::try_from(frame.data.len()).map_err(invalid)?;
        let big = self.header.big_endian;
        put_u32(&mut self.writer, ts_sec, big)?;
        put_u32(&mut self.writer, ts_frac, big)?;
        put_u32(&mut self.writer, caplen, big)?;
        put_u32(&mut self.writer, frame.origlen, big)?;
        self.writer.write_all(&frame.data)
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

fn write_global_header(writer: &mut BufWriter<File>, header: &FileHeader) -> io::Result<()> {
    let big = header.big_endian;
    let magic = if header.nanosecond {
        MAGIC_NANOSECOND
    } else {
        MAGIC_MICROSECOND
    };
    put_u32(writer, magic, big)?;
    put_u16(writer, header.version_major, big)?;
    put_u16(writer, header.version_minor, big)?;
    put_i32(writer, header.thiszone, big)?;
    put_u32(writer, header.sigfigs, big)?;
    put_u32(writer, header.snaplen, big)?;
    put_i32(writer, header.linktype, big)
}

/// Splits nanoseconds since the epoch into whole seconds and the fraction in the file's unit.
/// A microsecond file drops nanoseconds below one microsecond.
fn split_timestamp(ts_ns: u64, nanosecond: bool) -> io::Result<(u32, u32)> {
    let sec = ts_ns
        .checked_div(NANOS_PER_SEC)
        .ok_or_else(|| invalid("timestamp division failed"))?;
    let rem_ns = ts_ns
        .checked_rem(NANOS_PER_SEC)
        .ok_or_else(|| invalid("timestamp remainder failed"))?;
    let frac = if nanosecond {
        rem_ns
    } else {
        rem_ns
            .checked_div(NANOS_PER_MICRO)
            .ok_or_else(|| invalid("timestamp division failed"))?
    };
    let sec = u32::try_from(sec).map_err(invalid)?;
    let frac = u32::try_from(frac).map_err(invalid)?;
    Ok((sec, frac))
}

fn invalid<E>(err: E) -> io::Error
where
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    io::Error::new(io::ErrorKind::InvalidInput, err)
}

fn put_u16(writer: &mut impl Write, value: u16, big: bool) -> io::Result<()> {
    writer.write_all(&if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    })
}

fn put_u32(writer: &mut impl Write, value: u32, big: bool) -> io::Result<()> {
    writer.write_all(&if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    })
}

fn put_i32(writer: &mut impl Write, value: i32, big: bool) -> io::Result<()> {
    writer.write_all(&if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    })
}
