//! Joins classic pcap files that share one global header (ADR-001 plan step 18). Dev-only.
//!
//! Usage: `concat_pcap <out> <in1> [<in2> ...]`
//!
//! The first input's global header is written. Every later input must have a global header that
//! is byte-for-byte the same, or the run stops with an error. Records are copied in order and never
//! held in memory. The output is created new, so an existing file is an error. A failed run leaves
//! a partial `<out>` behind. Prints `records=<N>` when every input is copied.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::env;
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

const GLOBAL_HEADER_BYTES: usize = 24;
const RECORD_HEADER_BYTES: usize = 16;
const BUFFER_BYTES: usize = 1 << 20;

/// The four magic numbers of classic pcap: microsecond and nanosecond, in each byte order.
const CLASSIC_MAGICS: [[u8; 4]; 4] = [
    [0xd4, 0xc3, 0xb2, 0xa1],
    [0x4d, 0x3c, 0xb2, 0xa1],
    [0xa1, 0xb2, 0xc3, 0xd4],
    [0xa1, 0xb2, 0x3c, 0x4d],
];
const BIG_ENDIAN_MAGICS: [[u8; 4]; 2] = [[0xa1, 0xb2, 0xc3, 0xd4], [0xa1, 0xb2, 0x3c, 0x4d]];

const USAGE: &str = "usage: concat_pcap <out> <in1> [<in2> ...]";

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((out, inputs)) = args.split_first() else {
        return Err(USAGE.into());
    };
    if inputs.is_empty() {
        return Err(USAGE.into());
    }
    let records = concat(Path::new(out), inputs)?;
    println!("records={records}");
    Ok(())
}

fn concat(out: &Path, inputs: &[String]) -> Result<u64, Box<dyn Error>> {
    let file = OpenOptions::new().write(true).create_new(true).open(out)?;
    let mut writer = BufWriter::with_capacity(BUFFER_BYTES, file);
    let mut first_header: Option<[u8; GLOBAL_HEADER_BYTES]> = None;
    let mut records: u64 = 0;
    for input in inputs {
        let mut reader = BufReader::with_capacity(BUFFER_BYTES, File::open(input)?);
        let mut header = [0_u8; GLOBAL_HEADER_BYTES];
        reader
            .read_exact(&mut header)
            .map_err(|err| format!("{input}: cannot read global header: {err}"))?;
        let magic = header
            .first_chunk::<4>()
            .copied()
            .ok_or("global header is shorter than its magic")?;
        match first_header {
            None => {
                if !CLASSIC_MAGICS.contains(&magic) {
                    return Err(format!("{input} is not a classic pcap file").into());
                }
                writer.write_all(&header)?;
                first_header = Some(header);
            }
            Some(first) => {
                if first != header {
                    return Err(format!(
                        "{input} has a global header that differs from the first input"
                    )
                    .into());
                }
            }
        }
        let big_endian = BIG_ENDIAN_MAGICS.contains(&magic);
        let copied = copy_records(&mut reader, &mut writer, big_endian, input)?;
        records = records.checked_add(copied).ok_or("record count overflow")?;
    }
    writer.flush()?;
    Ok(records)
}

/// Copies every record of `reader` to `writer` and returns how many there were.
fn copy_records(
    reader: &mut impl Read,
    writer: &mut impl Write,
    big_endian: bool,
    input: &str,
) -> Result<u64, Box<dyn Error>> {
    let mut count: u64 = 0;
    loop {
        let mut head = [0_u8; RECORD_HEADER_BYTES];
        let got = read_up_to(reader, &mut head)?;
        if got == 0 {
            return Ok(count);
        }
        if got != RECORD_HEADER_BYTES {
            return Err(format!("{input}: record header cut short at record {count}").into());
        }
        let len_bytes: [u8; 4] = head
            .get(8..12)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("record header has no length field")?;
        let len = if big_endian {
            u32::from_be_bytes(len_bytes)
        } else {
            u32::from_le_bytes(len_bytes)
        };
        writer.write_all(&head)?;
        let wanted = u64::from(len);
        let copied = io::copy(&mut reader.by_ref().take(wanted), writer)?;
        if copied != wanted {
            return Err(format!("{input}: record {count} is cut short").into());
        }
        count = count.checked_add(1).ok_or("record count overflow")?;
    }
}

/// Fills `buf` as far as the reader allows and returns the number of bytes read. Returns less than
/// `buf.len()` only at the end of the input.
fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = buf.get_mut(filled..).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "buffer offset out of range")
        })?;
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}
