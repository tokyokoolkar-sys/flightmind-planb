//! Fetches the envelope line of one record from a recording file. A viewer uses this when a run has
//! a track index but no `envelopes.ndjson`.
//!
//! The recording is the source. The frame that holds the record is decoded again with
//! `clean::frame_envelope_lines`, the same code that `clean --envelopes` runs, so the line equals
//! the line that run wrote.
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::clean::{self, load_registry};
use crate::fault::Fault;
use crate::frame::{FrameReader, READER_BUFFER_BYTES};
use crate::spec::SpecRegistry;

/// Bytes read past the reader buffer bound. They let the reader see the end of a frame that is as
/// large as the reader accepts.
const FRAME_SLACK_BYTES: u64 = 64;

/// Why a record cannot be fetched from a recording file.
#[derive(Debug)]
pub enum FetchError {
    /// The file is not the size the run recorded as its input.
    WrongSize {
        expected: u64,
        actual: u64,
    },
    /// The build's CAT021 spec revision is not the one the run recorded.
    SpecMismatch {
        expected: String,
        found: String,
    },
    /// The bytes before the first frame do not fit in the reader buffer.
    PrefixTooLarge,
    /// The frame could not be read or decoded. The text says why.
    Frame(String),
    Io(io::Error),
}

/// A recording file opened for fetching. It keeps the bytes before the first frame. A frame is
/// read from its file offset behind those bytes, so the reader has the file header and the
/// interface blocks that the run had. For pcapng, only the blocks before the first frame are kept.
/// A frame on an interface that is described later fails with `FetchError::Frame`.
pub struct RecordingFile {
    path: PathBuf,
    source_file: String,
    prefix: Vec<u8>,
    linktype: i32,
    registry: SpecRegistry,
}

impl RecordingFile {
    /// Opens the recording at `path` and checks it against the run that cites it. `source_file` is
    /// the input's file name as the run stored it, and `spec_rev` is the spec revision the run
    /// recorded. The viewer refuses to link an overlay run (the check is in the view crate,
    /// `store.rs`), so this function does not check overlays.
    pub fn open(
        path: &Path,
        source_file: &str,
        input_bytes: u64,
        spec_rev: &str,
    ) -> Result<RecordingFile, FetchError> {
        let actual = fs::metadata(path).map_err(FetchError::Io)?.len();
        if actual != input_bytes {
            return Err(FetchError::WrongSize {
                expected: input_bytes,
                actual,
            });
        }
        let registry =
            load_registry(None).map_err(|err| FetchError::Io(io::Error::other(err.to_string())))?;
        let found = clean::spec_rev(&registry);
        if found != spec_rev {
            return Err(FetchError::SpecMismatch {
                expected: spec_rev.to_owned(),
                found,
            });
        }
        let file = File::open(path).map_err(FetchError::Io)?;
        let reader = FrameReader::new(file).map_err(fault_error)?;
        let linktype = reader.header().linktype;
        let prefix_len = reader.position();
        let buffer_len = u64::try_from(READER_BUFFER_BYTES).unwrap_or(u64::MAX);
        if prefix_len > buffer_len {
            return Err(FetchError::PrefixTooLarge);
        }
        let prefix = read_prefix(path, prefix_len)?;
        Ok(RecordingFile {
            path: path.to_path_buf(),
            source_file: source_file.to_owned(),
            prefix,
            linktype,
            registry,
        })
    }

    /// The envelope line, without its line end, of the record at `block_index` and `record_index`
    /// in the frame that starts at `frame_file_offset` and has index `frame_index`. Returns
    /// `Ok(None)` when that frame has no record envelope with those indexes.
    pub fn envelope_line(
        &self,
        frame_index: u64,
        frame_file_offset: u64,
        block_index: u32,
        record_index: u32,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        let mut file = File::open(&self.path).map_err(FetchError::Io)?;
        file.seek(SeekFrom::Start(frame_file_offset))
            .map_err(FetchError::Io)?;
        let bound = u64::try_from(READER_BUFFER_BYTES)
            .unwrap_or(u64::MAX)
            .checked_add(FRAME_SLACK_BYTES)
            .ok_or_else(|| FetchError::Frame("frame read bound overflows".to_owned()))?;
        let stream = Cursor::new(self.prefix.clone()).chain(file.take(bound));
        let mut reader = FrameReader::new(stream).map_err(fault_error)?;
        let mut frame = match reader.next() {
            Some(Ok(frame)) => frame,
            Some(Err(fault)) => return Err(fault_error(fault)),
            None => {
                return Err(FetchError::Frame(format!(
                    "no frame at file offset {frame_file_offset}"
                )))
            }
        };
        // The reader counts from the start of the stream, which begins with the prefix. The index
        // gives the frame's real index and offset, so those are set here.
        frame.index = frame_index;
        frame.file_offset = frame_file_offset;
        let lines =
            clean::frame_envelope_lines(&self.registry, &self.source_file, self.linktype, &frame)
                .map_err(FetchError::Frame)?;
        for line in lines {
            // Block-level and frame-level fault envelopes have no record index, so they never match.
            let keys: EnvelopeKeys = serde_json::from_slice(&line)
                .map_err(|err| FetchError::Frame(format!("envelope line is not JSON: {err}")))?;
            if keys.provenance.block_index_in_frame == Some(block_index)
                && keys.provenance.record_index_in_block == Some(record_index)
            {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }
}

/// The provenance keys of one envelope line. The other fields are ignored.
#[derive(Deserialize)]
struct EnvelopeKeys {
    provenance: ProvenanceKeys,
}

#[derive(Deserialize)]
struct ProvenanceKeys {
    block_index_in_frame: Option<u32>,
    record_index_in_block: Option<u32>,
}

/// The first `len` bytes of the file at `path`. Fails when the file is shorter than `len`.
fn read_prefix(path: &Path, len: u64) -> Result<Vec<u8>, FetchError> {
    let mut limited = File::open(path).map_err(FetchError::Io)?.take(len);
    let mut prefix = Vec::new();
    limited.read_to_end(&mut prefix).map_err(FetchError::Io)?;
    if u64::try_from(prefix.len()) != Ok(len) {
        return Err(FetchError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{} ends before byte {len}", path.display()),
        )));
    }
    Ok(prefix)
}

fn fault_error(fault: Fault) -> FetchError {
    let message = match fault.detail {
        Some(detail) => format!("{:?}: {detail}", fault.code),
        None => format!("{:?}", fault.code),
    };
    FetchError::Frame(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 24-byte global header of a little-endian classic pcap with nanosecond timestamps,
    /// snaplen 65535 and Ethernet link type.
    const CLASSIC_HEADER: [u8; 24] = [
        0x4d, 0x3c, 0xb2, 0xa1, // magic, nanosecond
        0x02, 0x00, // major version
        0x04, 0x00, // minor version
        0x00, 0x00, 0x00, 0x00, // thiszone
        0x00, 0x00, 0x00, 0x00, // sigfigs
        0xff, 0xff, 0x00, 0x00, // snaplen
        0x01, 0x00, 0x00, 0x00, // network: Ethernet
    ];

    #[test]
    fn prefix_of_a_classic_file_is_its_24_byte_header() -> Result<(), String> {
        let path =
            std::env::temp_dir().join(format!("fm-fetch-prefix-{}.pcap", std::process::id()));
        fs::write(&path, CLASSIC_HEADER).map_err(|err| err.to_string())?;
        let registry = load_registry(None).map_err(|err| err.to_string())?;
        let opened = RecordingFile::open(&path, "prefix.pcap", 24, &clean::spec_rev(&registry));
        let _ = fs::remove_file(&path);
        let file = opened.map_err(|err| format!("{err:?}"))?;
        assert_eq!(file.prefix, CLASSIC_HEADER);
        assert_eq!(file.linktype, 1);
        Ok(())
    }
}
