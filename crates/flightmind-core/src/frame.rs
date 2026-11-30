//! Reads classic pcap files frame by frame and extracts UDP datagrams from frames.
//!
//! pcapng input is refused by [`FrameReader::new`] for now.
use std::io::Read;
use std::net::IpAddr;

use etherparse::err::packet::SliceError;
use etherparse::err::{Layer, LenError};
use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice, LenSource, NetSlice, SlicedPacket, TransportSlice,
};
use pcap_parser::pcap::PcapHeader;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{create_reader, PcapBlockOwned, PcapError};

use crate::fault::{Action, Fault, FaultCode};

/// Size of the pcap reader buffer. A record larger than this gives `ERR_PCAP_RECORD_TOO_LARGE`.
pub const READER_BUFFER_BYTES: usize = 1 << 20;

const LINKTYPE_ETHERNET: i32 = 1;
const LINKTYPE_RAW: i32 = 101;
const LINKTYPE_LINUX_SLL: i32 = 113;
const LINKTYPE_IPV4: i32 = 228;
const LINKTYPE_IPV6: i32 = 229;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The parts of a classic pcap global header that the reader and writer share.
///
/// `big_endian` is the byte order of the multi-byte fields in the file. `nanosecond` is true when
/// record timestamps carry nanoseconds rather than microseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub big_endian: bool,
    pub nanosecond: bool,
    pub version_major: u16,
    pub version_minor: u16,
    pub thiszone: i32,
    pub sigfigs: u32,
    pub snaplen: u32,
    pub linktype: i32,
}

/// One captured record. `ts_ns` is nanoseconds since the Unix epoch, whatever the file's precision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Position of the record in the file, counting from 0.
    pub index: u64,
    /// Byte position of the record header in the file, counting from 0.
    pub file_offset: u64,
    pub ts_ns: u64,
    pub linktype: i32,
    pub origlen: u32,
    pub data: Vec<u8>,
}

/// A UDP datagram taken from a frame. `payload` is bounded by the UDP length field, so Ethernet
/// padding is not part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
    /// Byte offset of `payload` from the start of the frame data.
    pub payload_offset: u32,
}

/// What [`udp_of`] made of one frame.
#[derive(Debug, PartialEq)]
pub enum FrameOutcome<'a> {
    Udp(UdpDatagram<'a>),
    /// Not UDP, or a link type this crate does not slice, or bytes that did not parse as a frame.
    Passthrough,
    Fault(Fault),
}

/// Iterates over the frames of a classic pcap file.
pub struct FrameReader<'a> {
    blocks: Box<dyn PcapReaderIterator + Send + 'a>,
    header: FileHeader,
    next_index: u64,
    finished: bool,
}

enum Step {
    Record {
        used: usize,
        frame: Result<Frame, Fault>,
    },
    Other {
        used: usize,
    },
    NeedData,
    End,
    Fault(Fault),
}

impl<'a> FrameReader<'a> {
    /// Opens a pcap file and reads its global header. Fails if the header is unreadable, the file
    /// is empty, or the file is pcapng.
    pub fn new<R>(input: R) -> Result<FrameReader<'a>, Fault>
    where
        R: Read + Send + 'a,
    {
        let mut blocks =
            create_reader(READER_BUFFER_BYTES, input).map_err(|err| read_fault(err, 0))?;
        let (used, header) = match blocks.next() {
            Ok((used, PcapBlockOwned::LegacyHeader(pcap))) => (used, FileHeader::from_pcap(&pcap)?),
            Ok((_, PcapBlockOwned::NG(_))) => {
                return Err(file_fault(
                    FaultCode::ErrPcapFileCorrupt,
                    "pcapng input is not supported by the frame reader yet".to_string(),
                    0,
                ));
            }
            Ok((_, PcapBlockOwned::Legacy(_))) => {
                return Err(file_fault(
                    FaultCode::ErrPcapFileCorrupt,
                    "file has record data before any global header".to_string(),
                    0,
                ));
            }
            Err(err) => return Err(read_fault(err, 0)),
        };
        blocks.consume(used);
        Ok(FrameReader {
            blocks,
            header,
            next_index: 0,
            finished: false,
        })
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    fn fail(&mut self, fault: Fault) -> Option<Result<Frame, Fault>> {
        self.finished = true;
        Some(Err(fault))
    }
}

impl Iterator for FrameReader<'_> {
    type Item = Result<Frame, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            let file_offset = self.blocks.consumed();
            let step = match self.blocks.next() {
                Ok((used, PcapBlockOwned::Legacy(block))) => Step::Record {
                    used,
                    frame: frame_from_record(
                        self.next_index,
                        file_offset,
                        &self.header,
                        block.ts_sec,
                        block.ts_usec,
                        block.origlen,
                        block.data,
                    ),
                },
                Ok((used, _)) => Step::Other { used },
                Err(PcapError::Incomplete(_)) => Step::NeedData,
                Err(PcapError::Eof) => Step::End,
                Err(err) => Step::Fault(read_fault(err, file_offset)),
            };
            match step {
                Step::Record { used, frame } => {
                    self.blocks.consume(used);
                    return match frame {
                        Ok(frame) => {
                            self.next_index = self.next_index.saturating_add(1);
                            Some(Ok(frame))
                        }
                        Err(fault) => self.fail(fault),
                    };
                }
                Step::Other { used } => self.blocks.consume(used),
                Step::NeedData => {
                    let before = self.blocks.data().len();
                    if let Err(err) = self.blocks.refill() {
                        let fault = read_fault(err, file_offset);
                        return self.fail(fault);
                    }
                    // The reader only grows its buffer by reading. If a read added nothing and
                    // the input is not exhausted, the pending record cannot fit in the buffer.
                    if !self.blocks.reader_exhausted() && self.blocks.data().len() == before {
                        return self.fail(record_too_large(file_offset));
                    }
                }
                Step::End => {
                    self.finished = true;
                    return None;
                }
                Step::Fault(fault) => return self.fail(fault),
            }
        }
    }
}

impl FileHeader {
    fn from_pcap(pcap: &PcapHeader) -> Result<FileHeader, Fault> {
        // The reader parses this magic as a record format with an extra field, and this crate does
        // not handle that format.
        if pcap.is_modified_format() {
            return Err(file_fault(
                FaultCode::ErrPcapFileCorrupt,
                "pcap magic 0xa1b2cd34 (modified record format) is not supported".to_string(),
                0,
            ));
        }
        Ok(FileHeader {
            big_endian: pcap.is_bigendian(),
            nanosecond: pcap.is_nanosecond_precision(),
            version_major: pcap.version_major,
            version_minor: pcap.version_minor,
            thiszone: pcap.thiszone,
            sigfigs: pcap.sigfigs,
            snaplen: pcap.snaplen,
            linktype: pcap.network.0,
        })
    }
}

fn frame_from_record(
    index: u64,
    file_offset: usize,
    header: &FileHeader,
    ts_sec: u32,
    ts_frac: u32,
    origlen: u32,
    data: &[u8],
) -> Result<Frame, Fault> {
    let frac_unit_ns: u64 = if header.nanosecond { 1 } else { 1_000 };
    let ts_ns = u64::from(ts_sec)
        .checked_mul(NANOS_PER_SEC)
        .and_then(|sec_ns| sec_ns.checked_add(u64::from(ts_frac).checked_mul(frac_unit_ns)?));
    let Some(ts_ns) = ts_ns else {
        return Err(file_fault(
            FaultCode::ErrPcapFileCorrupt,
            format!("record {index} timestamp overflows u64 nanoseconds"),
            file_offset,
        ));
    };
    let Ok(record_offset) = u64::try_from(file_offset) else {
        return Err(file_fault(
            FaultCode::ErrPcapFileCorrupt,
            format!("record {index} file offset does not fit in u64"),
            file_offset,
        ));
    };
    Ok(Frame {
        index,
        file_offset: record_offset,
        ts_ns,
        linktype: header.linktype,
        origlen,
        data: data.to_vec(),
    })
}

/// Extracts the UDP datagram from one frame, or reports why it cannot be read.
///
/// `file_linktype` is the link type of the file the frame came from. A frame whose link type
/// differs from it is quarantined.
///
/// The payload is bounded by the UDP length field, so Ethernet padding is not included.
/// The pipeline quarantines the frame iff `fault.code.severity() == Severity::Error`.
pub fn udp_of(frame: &Frame, file_linktype: i32) -> FrameOutcome<'_> {
    if frame.linktype != file_linktype {
        return FrameOutcome::Fault(frame_fault(
            frame,
            FaultCode::ErrLinktypeMixed,
            Action::QuarantinedFrame,
            format!(
                "frame {}: link type {} differs from file link type {file_linktype}",
                frame.index, frame.linktype
            ),
        ));
    }
    let parsed = match frame.linktype {
        LINKTYPE_ETHERNET => SlicedPacket::from_ethernet(&frame.data),
        LINKTYPE_LINUX_SLL => SlicedPacket::from_linux_sll(&frame.data),
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => SlicedPacket::from_ip(&frame.data),
        other => {
            return FrameOutcome::Fault(frame_fault(
                frame,
                FaultCode::InfoSkippedLinktype,
                Action::Skipped,
                format!("link type {other}"),
            ));
        }
    };
    let sliced = match parsed {
        Ok(sliced) => sliced,
        Err(err) => return slice_error_outcome(frame, &err),
    };

    let (src_ip, dst_ip) = match &sliced.net {
        Some(NetSlice::Ipv4(ip)) => {
            let header = ip.header();
            if header.more_fragments() || header.fragments_offset().value() != 0 {
                return ip_fragmented(frame, offset_in(&frame.data, header.slice()));
            }
            (
                IpAddr::from(header.source()),
                IpAddr::from(header.destination()),
            )
        }
        Some(NetSlice::Ipv6(ip)) => {
            let header = ip.header();
            if ip.is_payload_fragmented() {
                return ip_fragmented(frame, offset_in(&frame.data, header.slice()));
            }
            (
                IpAddr::from(header.source()),
                IpAddr::from(header.destination()),
            )
        }
        _ => return FrameOutcome::Passthrough,
    };
    match &sliced.transport {
        Some(TransportSlice::Udp(udp)) => {
            let payload = udp.payload();
            let Some(payload_offset) = offset_in(&frame.data, payload) else {
                return FrameOutcome::Fault(frame_fault(
                    frame,
                    FaultCode::ErrFrameMalformed,
                    Action::QuarantinedFrame,
                    "payload offset not found".to_string(),
                ));
            };
            FrameOutcome::Udp(UdpDatagram {
                src_ip,
                dst_ip,
                src_port: udp.source_port(),
                dst_port: udp.destination_port(),
                payload,
                payload_offset,
            })
        }
        _ => FrameOutcome::Passthrough,
    }
}

/// Byte offset of `inner` inside `outer`, or None if `inner` does not lie within `outer`.
fn offset_in(outer: &[u8], inner: &[u8]) -> Option<u32> {
    let start = (inner.as_ptr() as usize).checked_sub(outer.as_ptr() as usize)?;
    if start.checked_add(inner.len())? > outer.len() {
        return None;
    }
    u32::try_from(start).ok()
}

fn slice_error_outcome<'a>(frame: &Frame, err: &SliceError) -> FrameOutcome<'a> {
    match err {
        SliceError::Len(len_err) => len_error_outcome(frame, len_err),
        SliceError::Tcp(_) => FrameOutcome::Passthrough,
        other => FrameOutcome::Fault(frame_fault(
            frame,
            FaultCode::ErrFrameMalformed,
            Action::QuarantinedFrame,
            format!("frame {}: {other}", frame.index),
        )),
    }
}

fn len_error_outcome<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    match err.layer {
        Layer::Ipv4Packet => probe_ipv4(frame, err),
        Layer::Ipv6Packet => probe_ipv6(frame, err),
        Layer::UdpPayload => truncated_udp(frame, err),
        Layer::UdpHeader => length_error_udp(frame, err),
        Layer::TcpHeader
        | Layer::Icmpv4
        | Layer::Icmpv4Timestamp
        | Layer::Icmpv4TimestampReply
        | Layer::Icmpv6
        | Layer::Igmp
        | Layer::Arp => FrameOutcome::Passthrough,
        _ => malformed_len(frame, err),
    }
}

/// Reads the IPv4 header that a cut packet starts with, to tell a cut UDP packet from a cut
/// packet of another protocol and from a fragment.
fn probe_ipv4<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    let Some(bytes) = frame.data.get(err.layer_start_offset..) else {
        return malformed_len(frame, err);
    };
    let Ok(header) = Ipv4HeaderSlice::from_slice(bytes) else {
        return malformed_len(frame, err);
    };
    if header.more_fragments() || header.fragments_offset().value() != 0 {
        return ip_fragmented(frame, u32::try_from(err.layer_start_offset).ok());
    }
    if header.protocol() != IpNumber::UDP {
        return FrameOutcome::Passthrough;
    }
    length_error_udp(frame, err)
}

/// Reads the IPv6 header that a cut packet starts with. See [`probe_ipv4`].
fn probe_ipv6<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    let Some(bytes) = frame.data.get(err.layer_start_offset..) else {
        return malformed_len(frame, err);
    };
    let Ok(header) = Ipv6HeaderSlice::from_slice(bytes) else {
        return malformed_len(frame, err);
    };
    let next_header = header.next_header();
    if next_header == IpNumber::IPV6_FRAGMENTATION_HEADER {
        return ip_fragmented(frame, u32::try_from(err.layer_start_offset).ok());
    }
    if next_header != IpNumber::UDP {
        return FrameOutcome::Passthrough;
    }
    length_error_udp(frame, err)
}

/// A length error on a UDP header or on a UDP packet inside an IP packet. The slice ending early
/// is a truncated datagram. Any other length source means a length field is wrong.
fn length_error_udp<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    match err.len_source {
        LenSource::Slice => truncated_udp(frame, err),
        _ => malformed_len(frame, err),
    }
}

fn ip_fragmented<'a>(frame: &Frame, frame_offset: Option<u32>) -> FrameOutcome<'a> {
    FrameOutcome::Fault(Fault {
        frame_offset,
        ..frame_fault(
            frame,
            FaultCode::ErrIpFragmented,
            Action::QuarantinedFrame,
            format!("frame {}: IP fragment, not reassembled", frame.index),
        )
    })
}

/// ERR_UDP_TRUNCATED from a length error. Records where the check failed, the length it needed
/// and the length it had.
fn truncated_udp<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    let detail = format!(
        "frame {}: {} bytes needed, {} captured",
        frame.index, err.required_len, err.len
    );
    FrameOutcome::Fault(Fault {
        frame_offset: u32::try_from(err.layer_start_offset).ok(),
        declared_len: u32::try_from(err.required_len).ok(),
        remaining_bytes: u32::try_from(err.len).ok(),
        ..frame_fault(
            frame,
            FaultCode::ErrUdpTruncated,
            Action::QuarantinedFrame,
            detail,
        )
    })
}

/// ERR_FRAME_MALFORMED from a length error. Records where the check failed and the etherparse
/// message. The required and remaining lengths are left out.
fn malformed_len<'a>(frame: &Frame, err: &LenError) -> FrameOutcome<'a> {
    FrameOutcome::Fault(Fault {
        frame_offset: u32::try_from(err.layer_start_offset).ok(),
        ..frame_fault(
            frame,
            FaultCode::ErrFrameMalformed,
            Action::QuarantinedFrame,
            err.to_string(),
        )
    })
}

/// A fault about one frame. It carries the frame's file offset and no in-frame offset.
fn frame_fault(frame: &Frame, code: FaultCode, action_taken: Action, detail: String) -> Fault {
    Fault {
        code,
        item_path: None,
        byte_offset_in_block: None,
        frame_offset: None,
        file_offset: Some(frame.file_offset),
        declared_len: None,
        remaining_bytes: None,
        action_taken,
        detail: Some(detail),
    }
}

/// A fault about the file as a whole, or about the record at `file_offset`.
fn file_fault(code: FaultCode, detail: String, file_offset: usize) -> Fault {
    Fault {
        code,
        item_path: None,
        byte_offset_in_block: None,
        frame_offset: None,
        file_offset: u64::try_from(file_offset).ok(),
        declared_len: None,
        remaining_bytes: None,
        action_taken: Action::None,
        detail: Some(detail),
    }
}

fn record_too_large(file_offset: usize) -> Fault {
    file_fault(
        FaultCode::ErrPcapRecordTooLarge,
        format!(
            "record is larger than the {READER_BUFFER_BYTES} byte reader buffer; reading stopped"
        ),
        file_offset,
    )
}

fn read_fault<I>(err: PcapError<I>, file_offset: usize) -> Fault {
    let reason = match err {
        PcapError::BufferTooSmall => return record_too_large(file_offset),
        PcapError::Eof => "file has no data",
        PcapError::UnexpectedEof => "file ends inside a record",
        PcapError::ReadError => "read error on the input",
        PcapError::Incomplete(_) => "record is incomplete",
        PcapError::HeaderNotRecognized => "file is not a pcap file",
        PcapError::NomError(_, _) | PcapError::OwnedNomError(_, _) => "record does not parse",
    };
    file_fault(
        FaultCode::ErrPcapFileCorrupt,
        format!("{reason}; reading stopped"),
        file_offset,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::pcap_out::PcapOut;
    use etherparse::PacketBuilder;
    use std::error::Error;
    use std::fs::{self, File};
    use std::io::Cursor;

    type TestResult = Result<(), Box<dyn Error>>;

    const PAYLOAD: [u8; 10] = [0x15, 0x00, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

    fn udp_frame_bytes(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
            .udp(21, 1234);
        let mut bytes = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut bytes, payload)?;
        Ok(bytes)
    }

    fn frame_of(data: Vec<u8>, linktype: i32) -> Result<Frame, Box<dyn Error>> {
        Ok(Frame {
            index: 0,
            file_offset: 0,
            ts_ns: 0,
            linktype,
            origlen: u32::try_from(data.len())?,
            data,
        })
    }

    fn expect_udp<'a>(outcome: FrameOutcome<'a>) -> Result<UdpDatagram<'a>, String> {
        match outcome {
            FrameOutcome::Udp(datagram) => Ok(datagram),
            other => Err(format!("expected UDP, got {other:?}")),
        }
    }

    fn expect_fault(outcome: FrameOutcome<'_>) -> Result<Fault, String> {
        match outcome {
            FrameOutcome::Fault(fault) => Ok(fault),
            other => Err(format!("expected a fault, got {other:?}")),
        }
    }

    fn global_header_bytes(magic: u32, linktype: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&2_u16.to_le_bytes());
        out.extend_from_slice(&4_u16.to_le_bytes());
        out.extend_from_slice(&0_i32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&65_535_u32.to_le_bytes());
        out.extend_from_slice(&linktype.to_le_bytes());
        out
    }

    fn record_bytes(data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let len = u32::try_from(data.len())?;
        let mut out = Vec::new();
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
        Ok(out)
    }

    #[test]
    fn frame_padded_ethernet_yields_only_the_udp_payload() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        data.resize(60, 0);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let datagram = expect_udp(udp_of(&frame, 1))?;
        assert_eq!(datagram.payload, &PAYLOAD[..]);
        assert_eq!(datagram.src_port, 21);
        assert_eq!(datagram.dst_port, 1234);
        Ok(())
    }

    #[test]
    fn frame_udp_length_past_captured_bytes_gives_udp_truncated() -> TestResult {
        // UDP length field (bytes 38..40: 14 Ethernet + 20 IPv4 + 4) set to 200, but only 52 bytes
        // are captured.
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        data.get_mut(38..40)
            .ok_or("frame shorter than the UDP length field")?
            .copy_from_slice(&200_u16.to_be_bytes());
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        match udp_of(&frame, 1) {
            FrameOutcome::Fault(fault) => {
                assert_eq!(fault.code, FaultCode::ErrUdpTruncated);
                assert_eq!(fault.action_taken, Action::QuarantinedFrame);
                Ok(())
            }
            other => Err(format!("expected ERR_UDP_TRUNCATED, got {other:?}").into()),
        }
    }

    #[test]
    fn frame_vlan_tagged_ethernet_yields_the_udp_payload() -> TestResult {
        let untagged = udp_frame_bytes(&PAYLOAD)?;
        let mut data = Vec::with_capacity(untagged.len().saturating_add(4));
        data.extend_from_slice(untagged.get(..12).ok_or("frame shorter than 12 bytes")?);
        data.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        data.extend_from_slice(untagged.get(12..).ok_or("frame shorter than 12 bytes")?);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let datagram = expect_udp(udp_of(&frame, 1))?;
        assert_eq!(datagram.payload, &PAYLOAD[..]);
        Ok(())
    }

    #[test]
    fn frame_three_records_round_trip_through_pcap_out_with_identical_bytes() -> TestResult {
        let header = FileHeader {
            big_endian: false,
            nanosecond: true,
            version_major: 2,
            version_minor: 4,
            thiszone: 0,
            sigfigs: 0,
            snaplen: 65_535,
            linktype: LINKTYPE_ETHERNET,
        };
        let frames: Vec<Frame> = [
            (1_796_058_000_123_456_789_u64, 60_usize, 24_u64),
            (1_796_058_000_123_456_790, 70, 100),
            (1_796_058_001_000_000_000, 80, 186),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (ts_ns, len, file_offset))| {
            let mut data = udp_frame_bytes(&PAYLOAD)?;
            data.resize(len, 0);
            Ok(Frame {
                index: u64::try_from(i)?,
                file_offset,
                ts_ns,
                linktype: LINKTYPE_ETHERNET,
                origlen: u32::try_from(len)?,
                data,
            })
        })
        .collect::<Result<_, Box<dyn Error>>>()?;

        let dir = std::env::temp_dir();
        let first = dir.join(format!("fm-step11-{}-first.pcap", std::process::id()));
        let second = dir.join(format!("fm-step11-{}-second.pcap", std::process::id()));
        let _ = fs::remove_file(&first);
        let _ = fs::remove_file(&second);

        let mut out = PcapOut::create(&first, &header).map_err(|e| format!("{e}"))?;
        for frame in &frames {
            out.write_frame(frame).map_err(|e| format!("{e}"))?;
        }
        out.finish().map_err(|e| format!("{e}"))?;

        let read_back: Vec<Frame> = FrameReader::new(File::open(&first)?)
            .map_err(|f| format!("{f:?}"))?
            .collect::<Result<_, Fault>>()
            .map_err(|f| format!("{f:?}"))?;
        assert_eq!(read_back, frames);

        let mut out = PcapOut::create(&second, &header).map_err(|e| format!("{e}"))?;
        for frame in &read_back {
            out.write_frame(frame).map_err(|e| format!("{e}"))?;
        }
        out.finish().map_err(|e| format!("{e}"))?;

        let identical = fs::read(&first)? == fs::read(&second)?;
        let _ = fs::remove_file(&first);
        let _ = fs::remove_file(&second);
        assert!(identical, "re-written file differs from the original bytes");
        Ok(())
    }

    #[test]
    fn frame_empty_input_is_refused_as_corrupt() -> TestResult {
        let result = FrameReader::new(std::io::empty());
        match result {
            Err(fault) => {
                assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt);
                Ok(())
            }
            Ok(_) => Err("empty input was accepted".into()),
        }
    }

    #[test]
    fn frame_udp_cut_to_50_bytes_gives_udp_truncated_at_offset_14() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        data.truncate(50);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrUdpTruncated);
        assert_eq!(fault.frame_offset, Some(14));
        Ok(())
    }

    #[test]
    fn frame_tcp_cut_to_50_bytes_passes_through() -> TestResult {
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
            .tcp(21, 1234, 0, 4096);
        let mut data = Vec::with_capacity(builder.size(PAYLOAD.len()));
        builder.write(&mut data, &PAYLOAD)?;
        data.truncate(50);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        assert_eq!(udp_of(&frame, 1), FrameOutcome::Passthrough);
        Ok(())
    }

    #[test]
    fn frame_ipv4_ihl_4_is_malformed() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        // The first IPv4 byte holds version (high nibble) and IHL (low nibble). 0x45 becomes 0x44.
        *data.get_mut(14).ok_or("frame shorter than 15 bytes")? = 0x44;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrFrameMalformed);
        assert_eq!(fault.action_taken, Action::QuarantinedFrame);
        Ok(())
    }

    #[test]
    fn frame_10_byte_ethernet_is_malformed() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        data.truncate(10);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrFrameMalformed);
        Ok(())
    }

    #[test]
    fn frame_link_type_147_is_skipped_as_info() -> TestResult {
        let data = udp_frame_bytes(&PAYLOAD)?;
        let frame = frame_of(data, 147)?;
        let fault = expect_fault(udp_of(&frame, 147))?;
        assert_eq!(fault.code, FaultCode::InfoSkippedLinktype);
        assert_eq!(fault.code.severity(), crate::fault::Severity::Info);
        assert_eq!(fault.action_taken, Action::Skipped);
        assert_eq!(fault.detail.as_deref(), Some("link type 147"));
        Ok(())
    }

    #[test]
    fn frame_link_type_differing_from_file_is_linktype_mixed() -> TestResult {
        let data = udp_frame_bytes(&PAYLOAD)?;
        let frame = frame_of(data, 101)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrLinktypeMixed);
        assert_eq!(fault.action_taken, Action::QuarantinedFrame);
        Ok(())
    }

    #[test]
    fn frame_ipv6_fragment_header_gives_ip_fragmented() -> TestResult {
        let mut data = vec![0_u8; 14];
        data.get_mut(12..14)
            .ok_or("ethernet header too short")?
            .copy_from_slice(&[0x86, 0xdd]);
        // IPv6 header: version 6, payload length 16, next header 44 (fragment), hop limit 64.
        let mut ipv6 = vec![0x60, 0, 0, 0, 0, 16, 44, 64];
        ipv6.extend_from_slice(&[0_u8; 15]);
        ipv6.push(1);
        ipv6.extend_from_slice(&[0_u8; 15]);
        ipv6.push(2);
        data.extend_from_slice(&ipv6);
        // Fragment header: next header 17 (UDP), offset 0 with more-fragments set, identification 1.
        data.extend_from_slice(&[17, 0, 0, 1, 0, 0, 0, 1]);
        // UDP header: ports 21 and 1234, length 8, checksum 0.
        data.extend_from_slice(&[0, 21, 4, 210, 0, 8, 0, 0]);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrIpFragmented);
        assert_eq!(fault.frame_offset, Some(14));
        Ok(())
    }

    #[test]
    fn frame_arp_passes_through() -> TestResult {
        let mut data = vec![0xff_u8; 6];
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        data.extend_from_slice(&[0x08, 0x06]);
        // ARP request for IPv4 over Ethernet: hardware 1, protocol 0x0800, lengths 6 and 4.
        data.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6, 192, 168, 1, 1]);
        data.extend_from_slice(&[0; 6]);
        data.extend_from_slice(&[192, 168, 1, 2]);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        assert_eq!(udp_of(&frame, 1), FrameOutcome::Passthrough);
        Ok(())
    }

    #[test]
    fn frame_payload_offset_is_42_plain_and_46_vlan() -> TestResult {
        let plain = frame_of(udp_frame_bytes(&PAYLOAD)?, LINKTYPE_ETHERNET)?;
        assert_eq!(expect_udp(udp_of(&plain, 1))?.payload_offset, 42);

        let untagged = udp_frame_bytes(&PAYLOAD)?;
        let mut tagged = Vec::with_capacity(untagged.len().saturating_add(4));
        tagged.extend_from_slice(untagged.get(..12).ok_or("frame shorter than 12 bytes")?);
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        tagged.extend_from_slice(untagged.get(12..).ok_or("frame shorter than 12 bytes")?);
        let vlan = frame_of(tagged, LINKTYPE_ETHERNET)?;
        assert_eq!(expect_udp(udp_of(&vlan, 1))?.payload_offset, 46);
        Ok(())
    }

    /// Overwrites the bytes at `at` with `bytes`. Fails if the frame is too short.
    fn patch(data: &mut [u8], at: usize, bytes: &[u8]) -> TestResult {
        data.get_mut(at..at.saturating_add(bytes.len()))
            .ok_or("frame shorter than the field to patch")?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// Inserts an 802.1Q tag after the two MAC addresses of an untagged Ethernet frame.
    fn with_vlan_tag(untagged: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut data = Vec::with_capacity(untagged.len().saturating_add(4));
        data.extend_from_slice(untagged.get(..12).ok_or("frame shorter than 12 bytes")?);
        data.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        data.extend_from_slice(untagged.get(12..).ok_or("frame shorter than 12 bytes")?);
        Ok(data)
    }

    #[test]
    fn frame_ipv4_total_length_0_is_malformed_at_offset_14() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        // IPv4 total length field: bytes 16..18.
        patch(&mut data, 16, &0_u16.to_be_bytes())?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrFrameMalformed);
        assert_eq!(fault.frame_offset, Some(14));
        Ok(())
    }

    #[test]
    fn frame_ipv4_total_length_0_with_tcp_protocol_passes_through() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        patch(&mut data, 16, &0_u16.to_be_bytes())?;
        // IPv4 protocol field: byte 23. 6 is TCP.
        patch(&mut data, 23, &[6])?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        assert_eq!(udp_of(&frame, 1), FrameOutcome::Passthrough);
        Ok(())
    }

    #[test]
    fn frame_udp_length_field_4_is_malformed() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        // UDP length field: bytes 38..40.
        patch(&mut data, 38, &4_u16.to_be_bytes())?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrFrameMalformed);
        assert_eq!(fault.action_taken, Action::QuarantinedFrame);
        Ok(())
    }

    #[test]
    fn frame_ipv4_total_length_24_udp_is_malformed() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        patch(&mut data, 16, &24_u16.to_be_bytes())?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrFrameMalformed);
        Ok(())
    }

    #[test]
    fn frame_udp_length_one_past_ip_payload_on_full_frame_gives_udp_truncated() -> TestResult {
        // The IPv4 payload is 18 bytes: an 8 byte UDP header and 10 bytes of data. A UDP length of
        // 19 is one byte more than the IPv4 payload holds.
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        patch(&mut data, 38, &19_u16.to_be_bytes())?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrUdpTruncated);
        Ok(())
    }

    #[test]
    fn frame_ipv4_fragment_gives_ip_fragmented_at_offset_14() -> TestResult {
        let mut data = udp_frame_bytes(&PAYLOAD)?;
        // Flags and fragment offset: bytes 20..22. 0x20 sets More Fragments, offset 0.
        patch(&mut data, 20, &[0x20, 0x00])?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrIpFragmented);
        assert_eq!(fault.frame_offset, Some(14));
        Ok(())
    }

    #[test]
    fn frame_ipv4_fragment_with_vlan_tag_gives_ip_fragmented_at_offset_18() -> TestResult {
        let mut data = with_vlan_tag(&udp_frame_bytes(&PAYLOAD)?)?;
        // The IPv4 flags and fragment offset move 4 bytes right with the VLAN tag: bytes 24..26.
        patch(&mut data, 24, &[0x20, 0x00])?;
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        let fault = expect_fault(udp_of(&frame, 1))?;
        assert_eq!(fault.code, FaultCode::ErrIpFragmented);
        assert_eq!(fault.frame_offset, Some(18));
        Ok(())
    }

    #[test]
    fn frame_arp_cut_to_20_bytes_passes_through() -> TestResult {
        let mut data = vec![0xff_u8; 6];
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        data.extend_from_slice(&[0x08, 0x06]);
        data.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6, 192, 168, 1, 1]);
        data.extend_from_slice(&[0; 6]);
        data.extend_from_slice(&[192, 168, 1, 2]);
        data.truncate(20);
        let frame = frame_of(data, LINKTYPE_ETHERNET)?;
        assert_eq!(udp_of(&frame, 1), FrameOutcome::Passthrough);
        Ok(())
    }

    #[test]
    fn frame_modified_pcap_magic_is_corrupt_at_offset_0() -> TestResult {
        let bytes = global_header_bytes(0xa1b2_cd34, 1);
        match FrameReader::new(Cursor::new(bytes)) {
            Err(fault) => {
                assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt);
                assert_eq!(fault.file_offset, Some(0));
                Ok(())
            }
            Ok(_) => Err("modified pcap magic was accepted".into()),
        }
    }

    #[test]
    fn frame_file_cut_inside_record_2_gives_corrupt_at_record_2_header() -> TestResult {
        let mut full = global_header_bytes(0xa1b2_c3d4, 1);
        full.extend_from_slice(&record_bytes(&[0xaa; 10])?);
        full.extend_from_slice(&record_bytes(&[0xbb; 20])?);
        // Keep record 2's 16-byte header and 8 of its 20 data bytes.
        let cut = full.get(..74).ok_or("file shorter than 74 bytes")?.to_vec();
        let reader = match FrameReader::new(Cursor::new(cut)) {
            Ok(reader) => reader,
            Err(fault) => return Err(format!("header refused: {fault:?}").into()),
        };
        let items: Vec<Result<Frame, Fault>> = reader.collect();
        assert_eq!(
            items.len(),
            2,
            "expected record 1, then one fault: {items:?}"
        );
        match items.first() {
            Some(Ok(frame)) => assert_eq!(frame.file_offset, 24),
            other => return Err(format!("record 1 not read: {other:?}").into()),
        }
        match items.get(1) {
            Some(Err(fault)) => {
                assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt);
                assert_eq!(fault.file_offset, Some(50));
            }
            other => return Err(format!("expected a fault for record 2: {other:?}").into()),
        }
        Ok(())
    }
}
