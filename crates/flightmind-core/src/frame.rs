//! Reads classic pcap and pcapng files frame by frame and extracts UDP datagrams from frames.
//!
//! For pcapng, the link type and the timestamp resolution come from the interface block of each
//! packet, and every timestamp is reported in nanoseconds.
use std::io::Read;
use std::net::IpAddr;

use etherparse::err::packet::SliceError;
use etherparse::err::{Layer, LenError};
use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice, LenSource, NetSlice, SlicedPacket, TransportSlice,
};
use pcap_parser::pcap::PcapHeader;
use pcap_parser::traits::{PcapNGPacketBlock, PcapReaderIterator};
use pcap_parser::{create_reader, Block, InterfaceDescriptionBlock, PcapBlockOwned, PcapError};

use crate::fault::{Action, Fault, FaultCode};

/// Size of the pcap reader buffer. A record larger than this gives `ERR_PCAP_RECORD_TOO_LARGE`.
pub const READER_BUFFER_BYTES: usize = 1 << 20;

const LINKTYPE_ETHERNET: i32 = 1;
const LINKTYPE_RAW: i32 = 101;
const LINKTYPE_LINUX_SLL: i32 = 113;
const LINKTYPE_IPV4: i32 = 228;
const LINKTYPE_IPV6: i32 = 229;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Snaplen used when a file or interface gives zero.
const DEFAULT_SNAPLEN: u32 = 262_144;

/// Timestamp units per second when an interface has no if_tsresol option (microseconds).
const DEFAULT_TSRESOL_UNITS: u64 = 1_000_000;

/// Most interfaces one pcapng section may describe. A section with more is refused as corrupt, so
/// the interface list has a fixed bound.
const MAX_INTERFACES: usize = 65_536;

/// Block types of the obsolete pcapng Packet Block. Both are refused as corrupt.
const OBSOLETE_PACKET_BLOCK: u32 = 0x0000_0002;
const OBSOLETE_PACKET_BLOCK_ALT: u32 = 0x0200_0000;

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
    /// Nanoseconds since the Unix epoch. At most 4_294_971_589_967_295_000 (classic pcap with ts_sec and ts_frac both u32::MAX), so it always has 19 digits or fewer, as envelope-1.0.0 requires.
    pub ts_ns: u64,
    /// Whole seconds, as the record header stores them: the field as read for a classic input,
    /// and `ts_ns` split by [`split_ns`] for a pcapng input.
    pub ts_sec: u32,
    /// The fraction of the second, in the unit of the file header: microseconds when the file has
    /// microsecond timestamps, nanoseconds otherwise. For a pcapng input, the nanoseconds of
    /// `ts_ns`. For every frame, `ts_ns` is `ts_sec` times 10^9 plus `ts_frac` times the unit.
    pub ts_frac: u32,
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

/// Iterates over the frames of a pcap or pcapng file.
pub struct FrameReader<'a> {
    blocks: Box<dyn PcapReaderIterator + Send + 'a>,
    header: FileHeader,
    /// Interfaces of the current pcapng section, in block order. Always empty for classic files.
    interfaces: Vec<Iface>,
    next_index: u64,
    finished: bool,
}

/// What one call to `read_block` found.
enum Got {
    Frame(Frame),
    /// A block without packet data, or a classic record header.
    Skipped,
    /// An Interface Description Block, now recorded in the interface list.
    Interface,
    End,
}

impl<'a> FrameReader<'a> {
    /// Opens a pcap or pcapng file and reads its header. Fails if the header is unreadable, the file
    /// is empty, or a pcapng file has a packet block or an interface block that cannot be read
    /// before its first interface.
    pub fn new<R>(input: R) -> Result<FrameReader<'a>, Fault>
    where
        R: Read + Send + 'a,
    {
        let blocks = create_reader(READER_BUFFER_BYTES, input).map_err(|err| read_fault(err, 0))?;
        let mut reader = FrameReader {
            blocks,
            // Replaced below. A pcapng file with no interface keeps this default.
            header: pcapng_header(LINKTYPE_ETHERNET, 0),
            interfaces: Vec::new(),
            next_index: 0,
            finished: false,
        };
        let (used, classic) = match reader.blocks.next() {
            Ok((used, PcapBlockOwned::LegacyHeader(pcap))) => {
                (used, Some(FileHeader::from_pcap(&pcap)?))
            }
            Ok((used, PcapBlockOwned::NG(Block::SectionHeader(_)))) => (used, None),
            Ok((_, PcapBlockOwned::NG(_))) => {
                return Err(file_fault(
                    FaultCode::ErrPcapFileCorrupt,
                    "pcapng file does not start with a section header".to_string(),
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
        reader.blocks.consume(used);
        match classic {
            Some(header) => reader.header = header,
            None => reader.read_to_first_interface()?,
        }
        Ok(reader)
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Byte offset in the input just past the last block read. Only the bytes the reader has
    /// consumed count, so after `next` returns a frame this is the end of that frame.
    pub fn position(&self) -> u64 {
        u64::try_from(self.blocks.consumed()).unwrap_or(u64::MAX)
    }

    fn fail(&mut self, fault: Fault) -> Option<Result<Frame, Fault>> {
        self.finished = true;
        Some(Err(fault))
    }

    /// Reads blocks until the first Interface Description Block, which sets the file header. If the
    /// file ends first, the header keeps its default and the reader yields no frames.
    fn read_to_first_interface(&mut self) -> Result<(), Fault> {
        loop {
            match self.read_block()? {
                Got::Interface => {
                    let Some(iface) = self.interfaces.first() else {
                        return Err(file_fault(
                            FaultCode::ErrPcapFileCorrupt,
                            "interface block was not recorded".to_string(),
                            0,
                        ));
                    };
                    self.header = pcapng_header(iface.linktype, iface.snaplen);
                    return Ok(());
                }
                Got::Frame(frame) => {
                    let offset = usize::try_from(frame.file_offset).unwrap_or(usize::MAX);
                    return Err(file_fault(
                        FaultCode::ErrPcapFileCorrupt,
                        "packet block before any interface description".to_string(),
                        offset,
                    ));
                }
                Got::End => {
                    self.finished = true;
                    return Ok(());
                }
                Got::Skipped => {}
            }
        }
    }

    /// Reads the next block and reports what it was. An incomplete block is retried after a refill.
    fn read_block(&mut self) -> Result<Got, Fault> {
        loop {
            let file_offset = self.blocks.consumed();
            let (used, got) = match self.blocks.next() {
                Ok((used, PcapBlockOwned::Legacy(block))) => {
                    let frame = frame_from_record(
                        self.next_index,
                        file_offset,
                        &self.header,
                        block.ts_sec,
                        block.ts_usec,
                        block.origlen,
                        block.data,
                    )?;
                    (used, Some(Got::Frame(frame)))
                }
                Ok((used, PcapBlockOwned::NG(block))) => {
                    let is_interface = matches!(block, Block::InterfaceDescription(_));
                    let got =
                        match ng_block(&block, file_offset, self.next_index, &mut self.interfaces)?
                        {
                            Some(frame) => Got::Frame(frame),
                            None if is_interface => Got::Interface,
                            None => Got::Skipped,
                        };
                    (used, Some(got))
                }
                Ok((used, PcapBlockOwned::LegacyHeader(_))) => (used, Some(Got::Skipped)),
                Err(PcapError::Incomplete(_)) => (0, None),
                Err(PcapError::Eof) => (0, Some(Got::End)),
                Err(PcapError::UnexpectedEof) => return Err(unframed_tail(file_offset)),
                Err(err) => return Err(read_fault(err, file_offset)),
            };
            self.blocks.consume(used);
            match got {
                Some(got) => return Ok(got),
                None => self.refill_for(file_offset)?,
            }
        }
    }

    /// Refills the reader buffer. Fails when a read added nothing while the input has not ended:
    /// the pending record is then larger than the buffer.
    fn refill_for(&mut self, file_offset: usize) -> Result<(), Fault> {
        let before = self.blocks.data().len();
        self.blocks
            .refill()
            .map_err(|err| read_fault(err, file_offset))?;
        // The reader only grows its buffer by reading.
        if !self.blocks.reader_exhausted() && self.blocks.data().len() == before {
            return Err(record_too_large(file_offset));
        }
        Ok(())
    }
}

impl Iterator for FrameReader<'_> {
    type Item = Result<Frame, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            match self.read_block() {
                Ok(Got::Frame(frame)) => {
                    self.next_index = self.next_index.saturating_add(1);
                    return Some(Ok(frame));
                }
                Ok(Got::Skipped | Got::Interface) => {}
                Ok(Got::End) => {
                    self.finished = true;
                    return None;
                }
                Err(fault) => return self.fail(fault),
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

/// One interface from an Interface Description Block, with the fields that packets need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Iface {
    linktype: i32,
    /// The snaplen from the block. Zero means no limit.
    snaplen: u32,
    /// Timestamp units per second, from the if_tsresol option. The default is 10^6.
    units_per_sec: u64,
    /// Whole seconds added to every timestamp, from the if_tsoffset option. The default is 0.
    offset_s: i64,
}

/// The file header of a pcapng file, taken from its first interface. Timestamps are always
/// nanoseconds, so `nanosecond` is true. A snaplen of zero becomes the default snaplen.
fn pcapng_header(linktype: i32, snaplen: u32) -> FileHeader {
    FileHeader {
        big_endian: false,
        nanosecond: true,
        version_major: 2,
        version_minor: 4,
        thiszone: 0,
        sigfigs: 0,
        snaplen: if snaplen == 0 {
            DEFAULT_SNAPLEN
        } else {
            snaplen
        },
        linktype,
    }
}

/// A fault that stops the reader, at a point in the file given by `file_offset`.
fn corrupt(file_offset: usize, detail: impl Into<String>) -> Fault {
    file_fault(FaultCode::ErrPcapFileCorrupt, detail.into(), file_offset)
}

fn iface_of(idb: &InterfaceDescriptionBlock<'_>, file_offset: usize) -> Result<Iface, Fault> {
    let units_per_sec = match idb.if_tsresol() {
        None => DEFAULT_TSRESOL_UNITS,
        Some(Ok(code)) => units_per_sec_of(code).ok_or_else(|| {
            corrupt(
                file_offset,
                format!("if_tsresol {code:#04x} is not a supported resolution"),
            )
        })?,
        Some(Err(_)) => {
            return Err(corrupt(file_offset, "if_tsresol option cannot be read"));
        }
    };
    let offset_s = match idb.if_tsoffset() {
        None => 0,
        Some(Ok(offset)) => offset,
        Some(Err(_)) => {
            return Err(corrupt(file_offset, "if_tsoffset option cannot be read"));
        }
    };
    Ok(Iface {
        linktype: idb.linktype.0,
        snaplen: idb.snaplen,
        units_per_sec,
        offset_s,
    })
}

/// Timestamp units per second for an if_tsresol value. With bit 7 clear the value is 10^v (v <= 19).
/// With bit 7 set it is 2^(v & 0x7f) (v & 0x7f <= 63). Anything else is None.
fn units_per_sec_of(code: u8) -> Option<u64> {
    let exponent = u32::from(code & 0x7f);
    if (code & 0x80) == 0 {
        if exponent > 19 {
            return None;
        }
        10_u64.checked_pow(exponent)
    } else {
        if exponent > 63 {
            return None;
        }
        1_u64.checked_shl(exponent)
    }
}

/// Splits nanoseconds since the Unix epoch into whole seconds and the nanoseconds within the second.
/// None when the seconds do not fit in u32.
pub fn split_ns(ts_ns: u64) -> Option<(u32, u32)> {
    let sec = u32::try_from(ts_ns.checked_div(NANOS_PER_SEC)?).ok()?;
    let frac = u32::try_from(ts_ns.checked_rem(NANOS_PER_SEC)?).ok()?;
    Some((sec, frac))
}

/// Nanoseconds since the Unix epoch for a timestamp in the interface's units. Floors the result.
/// None when the value is outside 0 to u32::MAX seconds plus 999_999_999 ns.
fn ts_ns_of(iface: &Iface, ts_high: u32, ts_low: u32) -> Option<u64> {
    let units = (u64::from(ts_high) << 32) | u64::from(ts_low);
    let sec_ns = u128::from(units)
        .checked_mul(u128::from(NANOS_PER_SEC))?
        .checked_div(u128::from(iface.units_per_sec))?;
    let offset_ns = i128::from(iface.offset_s).checked_mul(i128::from(NANOS_PER_SEC))?;
    let total = i128::try_from(sec_ns).ok()?.checked_add(offset_ns)?;
    let max = i128::from(
        u64::from(u32::MAX)
            .checked_mul(NANOS_PER_SEC)?
            .checked_add(999_999_999)?,
    );
    if (0..=max).contains(&total) {
        u64::try_from(total).ok()
    } else {
        None
    }
}

/// Handles one pcapng block. Returns the frame for a packet block, or None for a block that carries
/// no packet. A Section Header clears `interfaces` and an Interface Description adds to it.
fn ng_block(
    block: &Block<'_>,
    file_offset: usize,
    index: u64,
    interfaces: &mut Vec<Iface>,
) -> Result<Option<Frame>, Fault> {
    let record_offset = u64::try_from(file_offset)
        .map_err(|_| corrupt(file_offset, "file offset does not fit in u64"))?;
    match block {
        Block::SectionHeader(_) => {
            interfaces.clear();
            Ok(None)
        }
        Block::InterfaceDescription(idb) => {
            if interfaces.len() >= MAX_INTERFACES {
                return Err(corrupt(
                    file_offset,
                    format!("section has more than {MAX_INTERFACES} interfaces"),
                ));
            }
            interfaces.push(iface_of(idb, file_offset)?);
            Ok(None)
        }
        Block::EnhancedPacket(epb) => {
            let iface = usize::try_from(epb.if_id)
                .ok()
                .and_then(|i| interfaces.get(i))
                .ok_or_else(|| {
                    corrupt(
                        file_offset,
                        format!(
                            "packet {index} uses interface {} which is not described",
                            epb.if_id
                        ),
                    )
                })?;
            let ts_ns = ts_ns_of(iface, epb.ts_high, epb.ts_low).ok_or_else(|| {
                corrupt(
                    file_offset,
                    format!("packet {index} has a timestamp outside the supported range"),
                )
            })?;
            let (ts_sec, ts_frac) = split_ns(ts_ns).ok_or_else(|| {
                corrupt(
                    file_offset,
                    format!("packet {index} has a timestamp outside the supported range"),
                )
            })?;
            Ok(Some(Frame {
                index,
                file_offset: record_offset,
                ts_ns,
                ts_sec,
                ts_frac,
                linktype: iface.linktype,
                origlen: epb.origlen,
                data: epb.packet_data().to_vec(),
            }))
        }
        Block::SimplePacket(spb) => {
            let iface = interfaces
                .first()
                .ok_or_else(|| corrupt(file_offset, "simple packet block before any interface"))?;
            let mut caplen = usize::try_from(spb.origlen)
                .unwrap_or(usize::MAX)
                .min(spb.data.len());
            if iface.snaplen != 0 {
                let snaplen = usize::try_from(iface.snaplen).unwrap_or(usize::MAX);
                caplen = caplen.min(snaplen);
            }
            let data = spb
                .data
                .get(..caplen)
                .ok_or_else(|| corrupt(file_offset, "simple packet capture exceeds its block"))?;
            Ok(Some(Frame {
                index,
                file_offset: record_offset,
                ts_ns: 0,
                ts_sec: 0,
                ts_frac: 0,
                linktype: iface.linktype,
                origlen: spb.origlen,
                data: data.to_vec(),
            }))
        }
        Block::Unknown(unknown)
            if unknown.block_type == OBSOLETE_PACKET_BLOCK
                || unknown.block_type == OBSOLETE_PACKET_BLOCK_ALT =>
        {
            Err(corrupt(file_offset, "obsolete pcapng Packet Block"))
        }
        _ => Ok(None),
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
        ts_sec,
        ts_frac,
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

/// The input ends inside the record or block that starts at `file_offset`. Reading stops there.
fn unframed_tail(file_offset: usize) -> Fault {
    file_fault(
        FaultCode::ErrUnframedTail,
        "file ends inside a record; reading stopped".to_string(),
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
            ts_sec: 0,
            ts_frac: 0,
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
    fn frame_classic_microsecond_timestamp_at_the_u32_maximum_is_the_pcap_bound() -> TestResult {
        let header = FileHeader {
            big_endian: false,
            nanosecond: false,
            version_major: 2,
            version_minor: 4,
            thiszone: 0,
            sigfigs: 0,
            snaplen: 65_535,
            linktype: LINKTYPE_ETHERNET,
        };
        let frame = frame_from_record(0, 0, &header, u32::MAX, u32::MAX, 0, &[])
            .map_err(|fault| format!("{fault:?}"))?;
        assert_eq!(frame.ts_ns, 4_294_971_589_967_295_000);
        Ok(())
    }

    #[test]
    fn frame_nanosecond_timestamp_at_the_u32_maximum_is_the_pcapng_bound() -> TestResult {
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
        let frame = frame_from_record(0, 0, &header, u32::MAX, u32::MAX, 0, &[])
            .map_err(|fault| format!("{fault:?}"))?;
        assert_eq!(frame.ts_ns, 4_294_967_299_294_967_295);
        Ok(())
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
            let (ts_sec, ts_frac) =
                split_ns(ts_ns).ok_or("timestamp does not fit in u32 seconds")?;
            Ok(Frame {
                index: u64::try_from(i)?,
                file_offset,
                ts_ns,
                ts_sec,
                ts_frac,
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

    /// A pcapng section with a Section Header Block and `count` Interface Description Blocks.
    fn pcapng_section_with_interfaces(count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        // Section Header Block, 28 bytes: little-endian byte order, version 1.0, unknown length.
        out.extend_from_slice(&0x0A0D_0D0A_u32.to_le_bytes());
        out.extend_from_slice(&28_u32.to_le_bytes());
        out.extend_from_slice(&0x1A2B_3C4D_u32.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&(-1_i64).to_le_bytes());
        out.extend_from_slice(&28_u32.to_le_bytes());
        for _ in 0..count {
            // Interface Description Block, 20 bytes: Ethernet, snaplen 0, no options.
            out.extend_from_slice(&1_u32.to_le_bytes());
            out.extend_from_slice(&20_u32.to_le_bytes());
            out.extend_from_slice(&1_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&20_u32.to_le_bytes());
        }
        out
    }

    #[test]
    fn ng_refuses_the_65537th_interface_and_keeps_the_first_65536() -> TestResult {
        const LIMIT: usize = 65_536;
        let accepted = FrameReader::new(Cursor::new(pcapng_section_with_interfaces(LIMIT)))
            .map_err(|fault| format!("{fault:?}"))?;
        let items: Vec<Result<Frame, Fault>> = accepted.collect();
        assert!(items.is_empty(), "65536 interfaces gave {items:?}");

        let refused = FrameReader::new(Cursor::new(pcapng_section_with_interfaces(LIMIT + 1)))
            .map_err(|fault| format!("{fault:?}"))?;
        let fault = match refused.into_iter().next() {
            Some(Err(fault)) => fault,
            other => {
                return Err(format!("65537 interfaces: expected a fault, got {other:?}").into())
            }
        };
        assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt);
        assert_eq!(fault.action_taken, Action::None);
        // The 65537th block starts after the section header and the 65536 blocks before it.
        assert_eq!(fault.file_offset, Some(28 + 20 * u64::try_from(LIMIT)?));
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
    fn frame_file_cut_inside_record_2_gives_unframed_tail_at_record_2_header() -> TestResult {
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
                assert_eq!(fault.code, FaultCode::ErrUnframedTail);
                assert_eq!(fault.file_offset, Some(50));
            }
            other => return Err(format!("expected a fault for record 2: {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn frame_file_cut_inside_record_2_header_gives_unframed_tail_at_50() -> TestResult {
        let mut full = global_header_bytes(0xa1b2_c3d4, 1);
        full.extend_from_slice(&record_bytes(&[0xaa; 10])?);
        full.extend_from_slice(&record_bytes(&[0xbb; 20])?);
        // Keep record 2's header cut after 8 of its 16 bytes.
        let cut = full.get(..58).ok_or("file shorter than 58 bytes")?.to_vec();
        let items = items_of(cut)?;
        match items.as_slice() {
            [Ok(frame), Err(fault)] => {
                assert_eq!(frame.file_offset, 24);
                assert_eq!(fault.code, FaultCode::ErrUnframedTail);
                assert_eq!(fault.file_offset, Some(50));
            }
            other => return Err(format!("expected record 1, then one fault: {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_cut_inside_second_epb_gives_unframed_tail_at_its_block_start() -> TestResult {
        let be = false;
        let parts = [
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(0, 1, &PAYLOAD, 10, be)?,
            epb(0, 2, &PAYLOAD, 10, be)?,
        ];
        let offset: usize = parts.iter().take(3).map(Vec::len).sum();
        let mut bytes = file(&parts);
        // Remove the last 4 bytes, which are the trailing length of the second EPB.
        let whole = bytes.len();
        bytes.truncate(whole.checked_sub(4).ok_or("file shorter than 4 bytes")?);
        let items = items_of(bytes)?;
        match items.as_slice() {
            [Ok(_), Err(fault)] => {
                assert_eq!(fault.code, FaultCode::ErrUnframedTail);
                assert_eq!(fault.file_offset, Some(u64::try_from(offset)?));
            }
            other => return Err(format!("expected one frame, then one fault: {other:?}").into()),
        }
        Ok(())
    }

    // pcapng test helpers. Each takes `be`: true writes the block in big-endian byte order.

    const PCAPNG_SHB: u32 = 0x0A0D_0D0A;
    const PCAPNG_IDB: u32 = 1;
    const PCAPNG_SPB: u32 = 3;
    const PCAPNG_EPB: u32 = 6;
    const PCAPNG_NRB: u32 = 4;
    const PCAPNG_ISB: u32 = 5;

    fn word(value: u32, be: bool) -> [u8; 4] {
        if be {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    fn half(value: u16, be: bool) -> [u8; 2] {
        if be {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    /// Pads `bytes` with zeros to a multiple of four bytes.
    fn pad4(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.resize(bytes.len().next_multiple_of(4), 0);
        out
    }

    /// One block: type, total length, body, total length. The body must be a multiple of four bytes.
    fn block(block_type: u32, body: &[u8], be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        let total = u32::try_from(body.len().checked_add(12).ok_or("block too long")?)?;
        let mut out = Vec::new();
        out.extend_from_slice(&word(block_type, be));
        out.extend_from_slice(&word(total, be));
        out.extend_from_slice(body);
        out.extend_from_slice(&word(total, be));
        Ok(out)
    }

    /// One option: code, length, and a value padded to four bytes.
    fn option(code: u16, value: &[u8], be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut out = Vec::new();
        out.extend_from_slice(&half(code, be));
        out.extend_from_slice(&half(u16::try_from(value.len())?, be));
        out.extend_from_slice(&pad4(value));
        Ok(out)
    }

    /// The if_tsresol option (code 9). `code` is the raw resolution byte.
    fn tsresol(code: u8, be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        option(9, &[code], be)
    }

    /// The if_tsoffset option (code 14), in whole seconds.
    fn tsoffset(seconds: i64, be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        let bytes = if be {
            seconds.to_be_bytes()
        } else {
            seconds.to_le_bytes()
        };
        option(14, &bytes, be)
    }

    /// Section Header Block with version 1.0 and an unknown section length.
    fn shb(be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut body = Vec::new();
        body.extend_from_slice(&word(0x1A2B_3C4D, be));
        body.extend_from_slice(&half(1, be));
        body.extend_from_slice(&half(0, be));
        body.extend_from_slice(&[0xff; 8]);
        block(PCAPNG_SHB, &body, be)
    }

    /// Interface Description Block. `options` is the encoded option list, or empty for none.
    fn idb(
        linktype: u16,
        snaplen: u32,
        options: &[u8],
        be: bool,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut body = Vec::new();
        body.extend_from_slice(&half(linktype, be));
        body.extend_from_slice(&half(0, be));
        body.extend_from_slice(&word(snaplen, be));
        if !options.is_empty() {
            body.extend_from_slice(options);
            body.extend_from_slice(&[0, 0, 0, 0]);
        }
        block(PCAPNG_IDB, &body, be)
    }

    /// Enhanced Packet Block. `units` is the timestamp in the interface's units.
    fn epb(
        if_id: u32,
        units: u64,
        data: &[u8],
        origlen: u32,
        be: bool,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let ts_high = u32::try_from(units.checked_shr(32).ok_or("shift")?)?;
        let ts_low = u32::try_from(units & 0xffff_ffff)?;
        let mut body = Vec::new();
        body.extend_from_slice(&word(if_id, be));
        body.extend_from_slice(&word(ts_high, be));
        body.extend_from_slice(&word(ts_low, be));
        body.extend_from_slice(&word(u32::try_from(data.len())?, be));
        body.extend_from_slice(&word(origlen, be));
        body.extend_from_slice(&pad4(data));
        block(PCAPNG_EPB, &body, be)
    }

    /// Simple Packet Block on interface 0.
    fn spb(origlen: u32, data: &[u8], be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut body = Vec::new();
        body.extend_from_slice(&word(origlen, be));
        body.extend_from_slice(&pad4(data));
        block(PCAPNG_SPB, &body, be)
    }

    /// Name Resolution Block with only its end-of-records entry.
    fn nrb(be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        block(PCAPNG_NRB, &[0_u8; 4], be)
    }

    /// Interface Statistics Block with all fields zero.
    fn isb(be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        block(PCAPNG_ISB, &[0_u8; 12], be)
    }

    /// Joins blocks into one file, in order.
    fn file(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    /// Reads a whole file and returns its header and frames. Errors are returned as text.
    fn read_all(bytes: Vec<u8>) -> Result<(FileHeader, Vec<Frame>), String> {
        let reader = FrameReader::new(Cursor::new(bytes)).map_err(|f| format!("{f:?}"))?;
        let header = reader.header().clone();
        let frames = reader
            .collect::<Result<Vec<Frame>, Fault>>()
            .map_err(|f| format!("{f:?}"))?;
        Ok((header, frames))
    }

    /// Opens a file and returns every item the iterator yields, in order.
    fn items_of(bytes: Vec<u8>) -> Result<Vec<Result<Frame, Fault>>, String> {
        let reader = FrameReader::new(Cursor::new(bytes)).map_err(|f| format!("{f:?}"))?;
        Ok(reader.collect())
    }

    fn timestamps(frames: &[Frame]) -> Vec<u64> {
        frames.iter().map(|f| f.ts_ns).collect()
    }

    /// A small file with two byte orders' worth of blocks: one IDB, three packets, one NRB.
    fn sample_file(be: bool) -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(file(&[
            shb(be)?,
            idb(1, 0, &tsresol(9, be)?, be)?,
            epb(0, 7, &PAYLOAD, 10, be)?,
            nrb(be)?,
            epb(0, 8, &PAYLOAD, 10, be)?,
            spb(10, &PAYLOAD, be)?,
        ]))
    }

    #[test]
    fn frame_pcapng_two_packets_read_with_header_from_the_interface() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(0, 1_796_058_000_123_456, &PAYLOAD, 10, be)?,
            epb(0, 1_796_058_001_000_000, &PAYLOAD, 10, be)?,
        ]);
        let (header, frames) = read_all(bytes)?;
        assert_eq!(
            header,
            FileHeader {
                big_endian: false,
                nanosecond: true,
                version_major: 2,
                version_minor: 4,
                thiszone: 0,
                sigfigs: 0,
                snaplen: 262_144,
                linktype: 1,
            }
        );
        assert_eq!(
            timestamps(&frames),
            vec![1_796_058_000_123_456_000, 1_796_058_001_000_000_000]
        );
        assert!(frames.iter().all(|f| f.data == PAYLOAD));
        Ok(())
    }

    #[test]
    fn frame_pcapng_tsresol_9_is_exact() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsresol(9, be)?, be)?,
            epb(0, 1_796_058_000_123_456_789, &PAYLOAD, 10, be)?,
            epb(0, 42, &PAYLOAD, 10, be)?,
        ]);
        let (_, frames) = read_all(bytes)?;
        assert_eq!(timestamps(&frames), vec![1_796_058_000_123_456_789, 42]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_tsresol_0x94_floors() -> TestResult {
        // 0x94 has bit 7 set, so the resolution is 2^20 units per second.
        // 3 units is 2861.02 ns, which floors to 2861. 2^20 units is exactly 1 second.
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsresol(0x94, be)?, be)?,
            epb(0, 3, &PAYLOAD, 10, be)?,
            epb(0, 1_048_576, &PAYLOAD, 10, be)?,
        ]);
        let (_, frames) = read_all(bytes)?;
        assert_eq!(timestamps(&frames), vec![2_861, 1_000_000_000]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_tsresol_12_floors() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsresol(12, be)?, be)?,
            epb(0, 1_500_000_000_001, &PAYLOAD, 10, be)?,
        ]);
        let (_, frames) = read_all(bytes)?;
        assert_eq!(timestamps(&frames), vec![1_500_000_000]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_tsoffset_100_adds_100_seconds() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsoffset(100, be)?, be)?,
            epb(0, 5, &PAYLOAD, 10, be)?,
        ]);
        let (_, frames) = read_all(bytes)?;
        assert_eq!(timestamps(&frames), vec![100_000_005_000]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_second_interface_gives_linktype_101_and_mixed_fault() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            idb(101, 0, &[], be)?,
            epb(1, 7, &PAYLOAD, 10, be)?,
        ]);
        let (header, frames) = read_all(bytes)?;
        assert_eq!(header.linktype, 1);
        let frame = frames.first().ok_or("no frame read")?;
        assert_eq!(frame.linktype, 101);
        match udp_of(frame, header.linktype) {
            FrameOutcome::Fault(fault) => assert_eq!(fault.code, FaultCode::ErrLinktypeMixed),
            other => return Err(format!("expected ERR_LINKTYPE_MIXED, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_if_id_5_is_corrupt_then_the_reader_stops() -> TestResult {
        let be = false;
        let items = items_of(file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(5, 1, &PAYLOAD, 10, be)?,
        ]))?;
        match items.as_slice() {
            [Err(fault)] => assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt),
            other => return Err(format!("expected one fault, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_packet_before_any_interface_is_refused_by_new() -> TestResult {
        let be = false;
        let bytes = file(&[shb(be)?, epb(0, 1, &PAYLOAD, 10, be)?]);
        match FrameReader::new(Cursor::new(bytes)) {
            Err(fault) => assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt),
            Ok(_) => return Err("a packet before any interface was accepted".into()),
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_section_header_only_gives_default_header_and_no_frames() -> TestResult {
        let be = false;
        let (header, frames) = read_all(file(&[shb(be)?]))?;
        assert_eq!(
            header,
            FileHeader {
                big_endian: false,
                nanosecond: true,
                version_major: 2,
                version_minor: 4,
                thiszone: 0,
                sigfigs: 0,
                snaplen: 262_144,
                linktype: 1,
            }
        );
        assert!(frames.is_empty());
        Ok(())
    }

    #[test]
    fn frame_pcapng_interface_snaplen_0_gives_header_snaplen_262144() -> TestResult {
        let be = false;
        let (header, frames) = read_all(file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(0, 1, &PAYLOAD, 10, be)?,
        ]))?;
        assert_eq!(header.snaplen, 262_144);
        assert_eq!(frames.len(), 1);
        Ok(())
    }

    #[test]
    fn frame_pcapng_second_section_uses_its_own_tsresol() -> TestResult {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsresol(9, be)?, be)?,
            epb(0, 7, &PAYLOAD, 10, be)?,
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(0, 7, &PAYLOAD, 10, be)?,
        ]);
        let (_, frames) = read_all(bytes)?;
        assert_eq!(timestamps(&frames), vec![7, 7_000]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_simple_packet_is_cut_to_snaplen_64() -> TestResult {
        let be = false;
        let (_, frames) = read_all(file(&[
            shb(be)?,
            idb(1, 64, &[], be)?,
            spb(100, &[0xab; 64], be)?,
        ]))?;
        assert_eq!(frames.len(), 1);
        let frame = frames.first().ok_or("no frame read")?;
        assert_eq!(frame.data, vec![0xab_u8; 64]);
        assert_eq!(frame.ts_ns, 0);
        assert_eq!(frame.origlen, 100);
        Ok(())
    }

    #[test]
    fn frame_pcapng_big_endian_section_gives_the_same_frames() -> TestResult {
        let (header_le, frames_le) = read_all(sample_file(false)?)?;
        let (header_be, frames_be) = read_all(sample_file(true)?)?;
        assert_eq!(frames_le.len(), 3);
        assert_eq!(header_le, header_be);
        assert_eq!(frames_le, frames_be);
        Ok(())
    }

    #[test]
    fn frame_pcapng_name_and_statistics_blocks_are_skipped() -> TestResult {
        let be = false;
        let (_, frames) = read_all(file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            nrb(be)?,
            epb(0, 1, &PAYLOAD, 10, be)?,
            isb(be)?,
            epb(0, 2, &PAYLOAD, 10, be)?,
        ]))?;
        assert_eq!(
            frames.iter().map(|f| f.index).collect::<Vec<u64>>(),
            vec![0, 1]
        );
        assert_eq!(timestamps(&frames), vec![1_000, 2_000]);
        Ok(())
    }

    #[test]
    fn frame_pcapng_obsolete_packet_block_is_corrupt() -> TestResult {
        let be = false;
        for block_type in [2_u32, 0x0200_0000] {
            let items = items_of(file(&[
                shb(be)?,
                idb(1, 0, &[], be)?,
                block(block_type, &[0_u8; 20], be)?,
            ]))?;
            match items.as_slice() {
                [Err(fault)] => {
                    assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt);
                    assert_eq!(
                        fault.detail.as_deref(),
                        Some("obsolete pcapng Packet Block")
                    );
                }
                other => {
                    return Err(
                        format!("block {block_type:#x}: expected one fault, got {other:?}").into(),
                    )
                }
            }
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_seconds_above_u32_max_is_corrupt() -> TestResult {
        let be = false;
        // 2^32 seconds at the default microsecond resolution.
        let items = items_of(file(&[
            shb(be)?,
            idb(1, 0, &[], be)?,
            epb(0, 4_294_967_296_000_000, &PAYLOAD, 10, be)?,
        ]))?;
        match items.as_slice() {
            [Err(fault)] => assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt),
            other => return Err(format!("expected one fault, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn frame_pcapng_round_trip_through_pcap_out_keeps_data_time_length_and_link_type() -> TestResult
    {
        let be = false;
        let bytes = file(&[
            shb(be)?,
            idb(1, 0, &tsresol(9, be)?, be)?,
            epb(0, 1_796_058_000_123_456_789, &PAYLOAD, 10, be)?,
            epb(0, 1_796_058_001_000_000_000, &PAYLOAD, 10, be)?,
        ]);
        let (header, original) = read_all(bytes)?;
        let path = std::env::temp_dir().join(format!("fm-step11b-{}.pcap", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut out = PcapOut::create(&path, &header).map_err(|e| format!("{e}"))?;
        for frame in &original {
            out.write_frame(frame).map_err(|e| format!("{e}"))?;
        }
        out.finish().map_err(|e| format!("{e}"))?;
        let back = read_all(fs::read(&path)?);
        let _ = fs::remove_file(&path);
        let (classic_header, classic) = back?;
        assert_eq!(classic_header.linktype, 1);
        let key = |f: &Frame| (f.ts_ns, f.origlen, f.linktype, f.data.clone());
        assert_eq!(
            classic.iter().map(key).collect::<Vec<_>>(),
            original.iter().map(key).collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn frame_pcapng_unsupported_tsresol_is_refused_by_new() -> TestResult {
        let be = false;
        // 20 is above 10^19. 0xc0 is 2^64, since bit 7 is set and the exponent is 64.
        for code in [20_u8, 0xc0] {
            let bytes = file(&[shb(be)?, idb(1, 0, &tsresol(code, be)?, be)?]);
            match FrameReader::new(Cursor::new(bytes)) {
                Err(fault) => assert_eq!(fault.code, FaultCode::ErrPcapFileCorrupt),
                Ok(_) => return Err(format!("if_tsresol {code:#x} was accepted").into()),
            }
        }
        Ok(())
    }
}
