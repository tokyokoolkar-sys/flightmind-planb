//! Builds the classic pcap recordings read by `tests/fault_classes.rs` (ADR-001 plan step 16).
//! Each frame is Ethernet / IPv4 / UDP to port 21, with the IPv4 checksum set by the builder or
//! recomputed after a header change. The helpers are copied from `tests/clean.rs` and
//! `tests/envelope_schema.rs`, not shared.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
use std::error::Error;
use std::fs::File;
use std::path::Path;

use etherparse::PacketBuilder;
use flightmind_core::frame::{FileHeader, Frame, FrameReader};
use flightmind_core::sink::pcap_out::PcapOut;

pub type TestResult = Result<(), Box<dyn Error>>;

/// Timestamp of the first frame, in nanoseconds.
pub const TS: u64 = 1_796_058_000_123_456_789;

/// Byte offset of the UDP payload in a frame built by [`udp_frame`]: 14 + 20 + 8.
pub const PAYLOAD_OFFSET: u32 = 42;

/// A 30-byte CAT021 record: FSPEC, I010, I040, I130, I080, I170 and RE (BPS). Hand-worked in
/// `codec::decode`.
pub const GOOD_RECORD: [u8; 30] = [
    0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
    0x35, 0x0C, // I010
    0x0B, 0x8C, // I040
    0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
    0x48, 0x40, 0xD6, // I080
    0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
    0x04, 0x80, 0x08, 0x54, // RE
];

/// A record whose only item is RE (FRN 48), with L = 6 and 5 content bytes. The REF content uses
/// 3 of them, so the RE underflows: ERR_EXPLICIT_UNDERFLOW, and the RE stays raw. Copied from the
/// same record in `src/block.rs`.
pub const RE_UNDERFLOW_RECORD: [u8; 13] = [
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, // FSPEC: FRN 48 only
    0x06, 0x80, 0x08, 0x54, 0x00, 0x00, // RE: L = 6, content 80 08 54 00 00
];

/// One CAT021 block around `records`: CAT, a 16-bit LEN that counts the header, then the records.
pub fn block_of(records: &[&[u8]]) -> Result<Vec<u8>, Box<dyn Error>> {
    let body: Vec<u8> = records
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    raw_block(21, &body)
}

/// A block of category `cat` whose LEN is the header plus `body`.
pub fn raw_block(cat: u8, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let len = u16::try_from(body.len().saturating_add(3))?;
    let mut bytes = vec![cat];
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// The concatenation of `parts`, for a UDP payload that holds several blocks.
pub fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| part.iter().copied()).collect()
}

/// An Ethernet / IPv4 / UDP frame to port 21 carrying `payload`.
pub fn udp_bytes(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
        .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
        .udp(21, 1234);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

/// A frame with index `index`, carrying `data` in full.
pub fn frame_of(index: u64, data: Vec<u8>) -> Result<Frame, Box<dyn Error>> {
    let ts_ns = TS.saturating_add(index.saturating_mul(1_000_000));
    let (ts_sec, ts_frac) =
        flightmind_core::frame::split_ns(ts_ns).ok_or("timestamp does not fit")?;
    Ok(Frame {
        index,
        file_offset: 0,
        ts_ns,
        ts_sec,
        ts_frac,
        linktype: 1,
        origlen: u32::try_from(data.len())?,
        data,
    })
}

/// A UDP frame carrying `payload`.
pub fn udp_frame(index: u64, payload: &[u8]) -> Result<Frame, Box<dyn Error>> {
    frame_of(index, udp_bytes(payload)?)
}

/// The frame with its captured bytes cut to `captured`. Its original length stays the full
/// length, as a snaplen cut does.
pub fn snapped(mut frame: Frame, captured: usize) -> Frame {
    frame.data.truncate(captured);
    frame
}

/// An IPv4 fragment carrying `payload`: the More Fragments flag is set and the offset is 0. The
/// IPv4 checksum is recomputed after the change.
pub fn ipv4_fragment(index: u64, payload: &[u8]) -> Result<Frame, Box<dyn Error>> {
    let mut data = udp_bytes(payload)?;
    data.get_mut(20..22)
        .ok_or("frame shorter than the IPv4 flags")?
        .copy_from_slice(&[0x20, 0x00]);
    recompute_ipv4_checksum(&mut data)?;
    frame_of(index, data)
}

/// Sets the IPv4 header checksum at bytes 24..26 of an Ethernet frame. The header is bytes 14..34.
fn recompute_ipv4_checksum(data: &mut [u8]) -> Result<(), Box<dyn Error>> {
    let header = data
        .get_mut(14..34)
        .ok_or("frame shorter than an IPv4 header")?;
    header
        .get_mut(10..12)
        .ok_or("IPv4 header shorter than its checksum")?
        .copy_from_slice(&[0, 0]);
    let mut sum: u32 = 0;
    let (pairs, _) = header.as_chunks::<2>();
    for [hi, lo] in pairs {
        sum = sum.saturating_add(u32::from(u16::from_be_bytes([*hi, *lo])));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF).saturating_add(sum >> 16);
    }
    let checksum = !u16::try_from(sum)?;
    header
        .get_mut(10..12)
        .ok_or("IPv4 header shorter than its checksum")?
        .copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

/// The file header used by every fixture: classic, nanosecond, Ethernet.
pub fn header() -> FileHeader {
    FileHeader {
        big_endian: false,
        nanosecond: true,
        version_major: 2,
        version_minor: 4,
        thiszone: 0,
        sigfigs: 0,
        snaplen: 65_535,
        linktype: 1,
    }
}

/// Writes `frames` to `path` as a classic pcap. The parent directory must exist.
pub fn write_pcap(path: &Path, frames: &[Frame]) -> Result<(), Box<dyn Error>> {
    let mut out = PcapOut::create(path, &header())?;
    for frame in frames {
        out.write_frame(frame)?;
    }
    out.finish()?;
    Ok(())
}

/// Reads every frame of the pcap at `path`, with the file offset the reader gives each one.
pub fn read_frames(path: &Path) -> Result<Vec<Frame>, Box<dyn Error>> {
    let reader = FrameReader::new(File::open(path)?).map_err(|fault| format!("{fault:?}"))?;
    let frames = reader
        .collect::<Result<Vec<Frame>, _>>()
        .map_err(|fault| format!("{fault:?}"))?;
    Ok(frames)
}

/// An IPv4 / UDP packet to port 21 carrying `payload`, with no link header (raw IP, linktype 101).
pub fn raw_ip_bytes(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20).udp(21, 1234);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

/// pcapng block type codes. Copied from `src/frame.rs` test module.
const PCAPNG_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_IDB: u32 = 1;
const PCAPNG_EPB: u32 = 6;

/// Timestamp of the first packet in a pcapng file, in the default units (microseconds).
const PCAPNG_TS_BASE: u64 = 1_796_058_000_000_000;

/// Little-endian bytes of a 32-bit word. Copied from `src/frame.rs` test module.
fn word(value: u32, be: bool) -> [u8; 4] {
    if be {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// Little-endian bytes of a 16-bit half-word. Copied from `src/frame.rs` test module.
fn half(value: u16, be: bool) -> [u8; 2] {
    if be {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// Pads `bytes` with zeros to a multiple of four bytes. Copied from `src/frame.rs` test module.
fn pad4(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(bytes.len().next_multiple_of(4), 0);
    out
}

/// One block: type, total length, body, total length. Copied from `src/frame.rs` test module.
fn block(block_type: u32, body: &[u8], be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    let total = u32::try_from(body.len().checked_add(12).ok_or("block too long")?)?;
    let mut out = Vec::new();
    out.extend_from_slice(&word(block_type, be));
    out.extend_from_slice(&word(total, be));
    out.extend_from_slice(body);
    out.extend_from_slice(&word(total, be));
    Ok(out)
}

/// Section Header Block with version 1.0 and an unknown section length. Copied from
/// `src/frame.rs` test module.
fn shb(be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = Vec::new();
    body.extend_from_slice(&word(0x1A2B_3C4D, be));
    body.extend_from_slice(&half(1, be));
    body.extend_from_slice(&half(0, be));
    body.extend_from_slice(&[0xff; 8]);
    block(PCAPNG_SHB, &body, be)
}

/// Interface Description Block with no options. Copied from `src/frame.rs` test module.
fn idb(linktype: u16, snaplen: u32, be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = Vec::new();
    body.extend_from_slice(&half(linktype, be));
    body.extend_from_slice(&half(0, be));
    body.extend_from_slice(&word(snaplen, be));
    block(PCAPNG_IDB, &body, be)
}

/// Enhanced Packet Block. `units` is the timestamp in the interface's units. Copied from
/// `src/frame.rs` test module.
fn epb(if_id: u32, units: u64, data: &[u8], be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    let ts_high = u32::try_from(units.checked_shr(32).ok_or("shift")?)?;
    let ts_low = u32::try_from(units & 0xffff_ffff)?;
    // Captured length and original length are both the packet length: no snaplen cut.
    let len = u32::try_from(data.len())?;
    let mut body = Vec::new();
    body.extend_from_slice(&word(if_id, be));
    body.extend_from_slice(&word(ts_high, be));
    body.extend_from_slice(&word(ts_low, be));
    body.extend_from_slice(&word(len, be));
    body.extend_from_slice(&word(len, be));
    body.extend_from_slice(&pad4(data));
    block(PCAPNG_EPB, &body, be)
}

/// A little-endian pcapng file: a section header, interface 0 (Ethernet), interface 1 (raw IP),
/// then one enhanced packet block per `(interface id, packet bytes)` pair, in order.
pub fn two_interface_pcapng(packets: &[(u32, Vec<u8>)]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut parts = vec![
        shb(false)?,
        idb(1, 65_535, false)?,
        idb(101, 65_535, false)?,
    ];
    for (index, (if_id, data)) in packets.iter().enumerate() {
        let units = PCAPNG_TS_BASE.saturating_add(u64::try_from(index)?);
        parts.push(epb(*if_id, units, data, false)?);
    }
    Ok(parts.concat())
}
