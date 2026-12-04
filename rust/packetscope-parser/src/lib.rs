use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_parser::pcapng::Block;
use pcap_parser::traits::PcapNGPacketBlock;
use pcap_parser::{create_reader, Linktype, PcapBlockOwned, PcapError};
use serde::Serialize;

const INITIAL_BUFFER_SIZE: usize = 65_536;
const MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;
const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_TCP_FLOWS: usize = 2_048;
const MAX_TCP_FLOW_IDLE_PACKETS: usize = 100_000;
const MAX_TCP_STREAM_BUFFER: usize = 8 * 1024;
const MAX_TCP_PENDING_SEGMENTS: usize = 32;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CaptureTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PacketRecord {
    pub timestamp: Option<CaptureTimestamp>,
    pub source_ip: String,
    pub destination_ip: String,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub protocol: String,
    pub protocol_number: u8,
    pub tcp_flags: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_uri: Option<String>,
}

#[derive(Debug)]
pub enum ParserError {
    Capture(String),
    UnsupportedLinkType(i32),
    InvalidPacket(String),
    Output(io::Error),
}

impl fmt::Display for ParserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capture(message) => write!(formatter, "invalid or incomplete capture: {message}"),
            Self::UnsupportedLinkType(linktype) => {
                write!(formatter, "unsupported capture link type: {linktype}")
            }
            Self::InvalidPacket(message) => write!(formatter, "invalid packet: {message}"),
            Self::Output(error) => write!(formatter, "could not write parser output: {error}"),
        }
    }
}

impl std::error::Error for ParserError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Interface {
    linktype: Linktype,
    timestamp_resolution: u64,
    timestamp_offset: i64,
}

/// Reads a PCAP or PCAPNG stream and emits normalized IP packet records one at a time.
pub fn parse_capture<R, F>(input: R, mut emit: F) -> Result<usize, ParserError>
where
    R: Read + Send,
    F: FnMut(PacketRecord) -> io::Result<()>,
{
    let mut reader = create_reader(INITIAL_BUFFER_SIZE, input)
        .map_err(|error| ParserError::Capture(format!("{error:?}")))?;
    let mut buffer_size = INITIAL_BUFFER_SIZE;
    let mut previous_incomplete = None;
    let mut legacy_interface = None;
    let mut interfaces = Vec::<Interface>::new();
    let mut tcp_reassembler = TcpReassembler::default();
    let mut emitted = 0;

    loop {
        match reader.next() {
            Ok((offset, block)) => {
                previous_incomplete = None;
                match block {
                    PcapBlockOwned::LegacyHeader(header) => {
                        let timestamp_resolution = if header.is_nanosecond_precision() {
                            1_000_000_000
                        } else {
                            1_000_000
                        };
                        legacy_interface = Some(Interface {
                            linktype: header.network,
                            timestamp_resolution,
                            timestamp_offset: 0,
                        });
                    }
                    PcapBlockOwned::Legacy(packet) => {
                        let interface = legacy_interface.ok_or_else(|| {
                            ParserError::Capture("packet appeared before the PCAP header".into())
                        })?;
                        let timestamp = timestamp_from_parts(
                            i64::from(packet.ts_sec),
                            u64::from(packet.ts_usec),
                            interface.timestamp_resolution,
                            interface.timestamp_offset,
                        )?;
                        emit_packet(
                            packet.data,
                            interface.linktype,
                            Some(timestamp),
                            &mut tcp_reassembler,
                            &mut emit,
                            &mut emitted,
                        )?;
                    }
                    PcapBlockOwned::NG(block) => match block {
                        Block::SectionHeader(_) => {
                            interfaces.clear();
                            tcp_reassembler.flows.clear();
                        }
                        Block::InterfaceDescription(description) => {
                            let timestamp_resolution =
                                description.ts_resolution().ok_or_else(|| {
                                    ParserError::Capture(
                                        "PCAPNG interface has an invalid timestamp resolution"
                                            .into(),
                                    )
                                })?;
                            interfaces.push(Interface {
                                linktype: description.linktype,
                                timestamp_resolution,
                                timestamp_offset: description.ts_offset(),
                            });
                        }
                        Block::EnhancedPacket(packet) => {
                            let interface =
                                interfaces.get(packet.if_id as usize).ok_or_else(|| {
                                    ParserError::Capture(format!(
                                        "PCAPNG packet references missing interface {}",
                                        packet.if_id
                                    ))
                                })?;
                            let ticks =
                                (u64::from(packet.ts_high) << 32) | u64::from(packet.ts_low);
                            let timestamp = timestamp_from_ticks(
                                ticks,
                                interface.timestamp_resolution,
                                interface.timestamp_offset,
                            )?;
                            emit_packet(
                                packet.packet_data(),
                                interface.linktype,
                                Some(timestamp),
                                &mut tcp_reassembler,
                                &mut emit,
                                &mut emitted,
                            )?;
                        }
                        Block::SimplePacket(packet) => {
                            let interface = interfaces.first().ok_or_else(|| {
                                ParserError::Capture(
                                    "PCAPNG simple packet appeared before an interface".into(),
                                )
                            })?;
                            emit_packet(
                                packet.packet_data(),
                                interface.linktype,
                                None,
                                &mut tcp_reassembler,
                                &mut emit,
                                &mut emitted,
                            )?;
                        }
                        _ => {}
                    },
                }
                reader.consume(offset);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                if reader.reader_exhausted() {
                    return Err(ParserError::Capture("truncated final block".into()));
                }
                let state = (reader.position(), reader.data().len());
                if previous_incomplete == Some(state) {
                    if buffer_size >= MAX_BUFFER_SIZE {
                        return Err(ParserError::Capture(format!(
                            "capture block exceeds the {} MiB parser limit",
                            MAX_BUFFER_SIZE / (1024 * 1024)
                        )));
                    }
                    buffer_size = (buffer_size * 2).min(MAX_BUFFER_SIZE);
                    if !reader.grow(buffer_size) {
                        return Err(ParserError::Capture(
                            "could not grow the capture parser buffer".into(),
                        ));
                    }
                }
                previous_incomplete = Some(state);
                reader
                    .refill()
                    .map_err(|error| ParserError::Capture(format!("{error:?}")))?;
            }
            Err(error) => return Err(ParserError::Capture(format!("{error:?}"))),
        }
    }

    Ok(emitted)
}

fn emit_packet<F>(
    bytes: &[u8],
    linktype: Linktype,
    timestamp: Option<CaptureTimestamp>,
    tcp_reassembler: &mut TcpReassembler,
    emit: &mut F,
    emitted: &mut usize,
) -> Result<(), ParserError>
where
    F: FnMut(PacketRecord) -> io::Result<()>,
{
    let packet = parse_packet(bytes, linktype)?;
    if let Some(mut packet) = packet {
        packet.record.timestamp = timestamp;
        if let Some(segment) = packet.tcp_segment {
            if let Some(uri) = tcp_reassembler.observe(segment) {
                packet.record.http_uri.get_or_insert(uri);
            }
        }
        emit(packet.record).map_err(ParserError::Output)?;
        *emitted += 1;
    }
    Ok(())
}

struct ParsedPacket {
    record: PacketRecord,
    tcp_segment: Option<TcpSegment>,
}

fn parse_packet(bytes: &[u8], linktype: Linktype) -> Result<Option<ParsedPacket>, ParserError> {
    let packet = match linktype.0 {
        1 => SlicedPacket::from_ethernet(bytes),
        101 | 228 | 229 => SlicedPacket::from_ip(bytes),
        113 => SlicedPacket::from_linux_sll(bytes),
        0 => {
            let payload = bytes.get(4..).ok_or_else(|| {
                ParserError::InvalidPacket("loopback frame is shorter than its header".into())
            })?;
            SlicedPacket::from_ip(payload)
        }
        other => return Err(ParserError::UnsupportedLinkType(other)),
    }
    .map_err(|error| ParserError::InvalidPacket(format!("{error:?}")))?;

    let Some(network) = packet.net.as_ref() else {
        return Ok(None);
    };
    let (source_ip, destination_ip, ip_protocol) = match network {
        NetSlice::Ipv4(ip) => (
            ip.header().source_addr().to_string(),
            ip.header().destination_addr().to_string(),
            ip.payload_ip_number().0,
        ),
        NetSlice::Ipv6(ip) => (
            ip.header().source_addr().to_string(),
            ip.header().destination_addr().to_string(),
            ip.payload().ip_number.0,
        ),
        NetSlice::Arp(_) => return Ok(None),
    };

    let (
        protocol,
        protocol_number,
        source_port,
        destination_port,
        tcp_flags,
        http_uri,
        tcp_segment,
    ) = match packet.transport.as_ref() {
        Some(TransportSlice::Tcp(tcp)) => {
            let flags = tcp_flags(tcp.slice());
            (
                "tcp".to_owned(),
                6,
                Some(tcp.source_port()),
                Some(tcp.destination_port()),
                Some(flags),
                parse_http_uri(tcp.payload()),
                Some(TcpSegment {
                    source_ip: source_ip.clone(),
                    destination_ip: destination_ip.clone(),
                    source_port: tcp.source_port(),
                    destination_port: tcp.destination_port(),
                    sequence: tcp.sequence_number(),
                    syn: tcp.syn(),
                    fin_or_rst: tcp.fin() || tcp.rst(),
                    payload: tcp.payload().to_vec(),
                }),
            )
        }
        Some(TransportSlice::Udp(udp)) => (
            "udp".to_owned(),
            17,
            Some(udp.source_port()),
            Some(udp.destination_port()),
            None,
            None,
            None,
        ),
        Some(TransportSlice::Icmpv4(_)) => ("icmp".to_owned(), 1, None, None, None, None, None),
        Some(TransportSlice::Icmpv6(_)) => ("icmpv6".to_owned(), 58, None, None, None, None, None),
        Some(TransportSlice::Igmp(_)) => ("igmp".to_owned(), 2, None, None, None, None, None),
        None => (
            format!("ip-{ip_protocol}"),
            ip_protocol,
            None,
            None,
            None,
            None,
            None,
        ),
    };

    Ok(Some(ParsedPacket {
        record: PacketRecord {
            timestamp: None,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol,
            protocol_number,
            tcp_flags,
            http_uri,
        },
        tcp_segment,
    }))
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct TcpFlowKey {
    source_ip: String,
    destination_ip: String,
    source_port: u16,
    destination_port: u16,
}

struct TcpSegment {
    source_ip: String,
    destination_ip: String,
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    syn: bool,
    fin_or_rst: bool,
    payload: Vec<u8>,
}

#[derive(Default)]
struct TcpFlow {
    next_sequence: u32,
    buffer: Vec<u8>,
    pending: BTreeMap<u32, Vec<u8>>,
    pending_bytes: usize,
    last_seen: usize,
}

#[derive(Default)]
struct TcpReassembler {
    flows: HashMap<TcpFlowKey, TcpFlow>,
    packet_index: usize,
}

impl TcpReassembler {
    fn observe(&mut self, segment: TcpSegment) -> Option<String> {
        self.packet_index += 1;
        if self.packet_index % 1024 == 0 {
            self.flows.retain(|_, flow| {
                self.packet_index.saturating_sub(flow.last_seen) <= MAX_TCP_FLOW_IDLE_PACKETS
            });
        }

        let key = TcpFlowKey {
            source_ip: segment.source_ip.clone(),
            destination_ip: segment.destination_ip.clone(),
            source_port: segment.source_port,
            destination_port: segment.destination_port,
        };
        let sequence = segment.sequence.wrapping_add(u32::from(segment.syn));
        if segment.syn {
            self.flows.remove(&key);
        }
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_TCP_FLOWS {
            if let Some(oldest_key) = self
                .flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_seen)
                .map(|(key, _)| key.clone())
            {
                self.flows.remove(&oldest_key);
            }
        }

        let flow = self.flows.entry(key.clone()).or_insert_with(|| TcpFlow {
            next_sequence: sequence,
            ..TcpFlow::default()
        });
        flow.last_seen = self.packet_index;

        let uri = if segment.payload.is_empty() {
            None
        } else {
            insert_tcp_payload(flow, sequence, &segment.payload)
        };
        if segment.fin_or_rst {
            self.flows.remove(&key);
        }
        uri
    }
}

fn insert_tcp_payload(flow: &mut TcpFlow, sequence: u32, payload: &[u8]) -> Option<String> {
    let mut matched_uri = append_contiguous_payload(flow, sequence, payload);
    while flow.pending.contains_key(&flow.next_sequence) {
        let pending = flow.pending.remove(&flow.next_sequence)?;
        flow.pending_bytes = flow.pending_bytes.saturating_sub(pending.len());
        let uri = append_contiguous_payload(flow, flow.next_sequence, &pending);
        if matched_uri.is_none() {
            matched_uri = uri;
        }
    }
    matched_uri
}

fn append_contiguous_payload(flow: &mut TcpFlow, sequence: u32, payload: &[u8]) -> Option<String> {
    let offset = sequence.wrapping_sub(flow.next_sequence) as i32;
    if offset > 0 {
        if offset as usize <= MAX_TCP_STREAM_BUFFER
            && flow.pending.len() < MAX_TCP_PENDING_SEGMENTS
            && !flow.pending.contains_key(&sequence)
            && flow
                .pending_bytes
                .saturating_add(flow.buffer.len())
                .saturating_add(payload.len())
                <= MAX_TCP_STREAM_BUFFER
        {
            flow.pending.insert(sequence, payload.to_vec());
            flow.pending_bytes += payload.len();
        }
        return None;
    }

    let overlap = offset.unsigned_abs() as usize;
    if overlap >= payload.len() {
        return None;
    }
    let payload = &payload[overlap..];
    flow.next_sequence = flow.next_sequence.wrapping_add(payload.len() as u32);
    let available = MAX_TCP_STREAM_BUFFER.saturating_sub(flow.buffer.len());
    flow.buffer
        .extend_from_slice(&payload[..payload.len().min(available)]);

    let mut matched_uri = None;
    while let Some(line_end) = flow.buffer.iter().position(|byte| *byte == b'\n') {
        if matched_uri.is_none() {
            matched_uri = parse_http_uri(&flow.buffer[..=line_end]);
        }
        let line_length = line_end + 1;
        flow.buffer.drain(..line_length);
        if matched_uri.is_some() {
            break;
        }
    }

    if flow.buffer.len() == MAX_TCP_STREAM_BUFFER && !flow.buffer.contains(&b'\n') {
        flow.buffer.clear();
        flow.pending.clear();
        flow.pending_bytes = 0;
    }
    matched_uri
}

fn parse_http_uri(payload: &[u8]) -> Option<String> {
    const MAX_REQUEST_LINE_LENGTH: usize = 8 * 1024;
    const MAX_URI_LENGTH: usize = 4 * 1024;

    let line_end = payload
        .iter()
        .take(MAX_REQUEST_LINE_LENGTH)
        .position(|byte| *byte == b'\n')?;
    let request_line = payload[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&payload[..line_end]);
    let request_line = std::str::from_utf8(request_line).ok()?;
    let mut fields = request_line.split_ascii_whitespace();
    let method = fields.next()?;
    let uri = fields.next()?;
    let version = fields.next()?;

    if fields.next().is_some()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || uri.len() > MAX_URI_LENGTH
        || !uri.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(uri.to_owned())
}

fn tcp_flags(header: &[u8]) -> u16 {
    let flags = header[13];
    let ns = u16::from(header[12] & 0x01 != 0) << 8;
    ns | u16::from(flags)
}

fn timestamp_from_parts(
    seconds: i64,
    fraction: u64,
    resolution: u64,
    offset: i64,
) -> Result<CaptureTimestamp, ParserError> {
    if resolution == 0 || fraction >= resolution {
        return Err(ParserError::Capture(
            "timestamp fraction is outside its declared resolution".into(),
        ));
    }
    let seconds = seconds
        .checked_add(offset)
        .ok_or_else(|| ParserError::Capture("timestamp is outside the supported range".into()))?;
    let nanoseconds = ((u128::from(fraction) * NANOS_PER_SECOND) / u128::from(resolution)) as u32;
    Ok(CaptureTimestamp {
        seconds,
        nanoseconds,
    })
}

fn timestamp_from_ticks(
    ticks: u64,
    resolution: u64,
    offset: i64,
) -> Result<CaptureTimestamp, ParserError> {
    if resolution == 0 {
        return Err(ParserError::Capture(
            "PCAPNG interface has zero timestamp resolution".into(),
        ));
    }
    let seconds = i64::try_from(ticks / resolution)
        .map_err(|_| ParserError::Capture("timestamp is outside the supported range".into()))?;
    timestamp_from_parts(seconds, ticks % resolution, resolution, offset)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_classic_pcap_tcp_syn() {
        let frame = ethernet_ipv4_tcp(0x02);
        let capture = classic_pcap(&frame, 1, 500_000);
        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].timestamp,
            Some(CaptureTimestamp {
                seconds: 1,
                nanoseconds: 500_000_000,
            })
        );
        assert_eq!(records[0].source_ip, "192.0.2.10");
        assert_eq!(records[0].destination_ip, "198.51.100.20");
        assert_eq!(records[0].source_port, Some(40_000));
        assert_eq!(records[0].destination_port, Some(443));
        assert_eq!(records[0].protocol, "tcp");
        assert_eq!(records[0].tcp_flags, Some(0x02));
    }

    #[test]
    fn extracts_http_uri_from_a_single_tcp_payload() {
        let uri = b"GET /rdxr020304.dat HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut frame = ethernet_ipv4_tcp(0x10);
        frame[16..18].copy_from_slice(&((40 + uri.len()) as u16).to_be_bytes());
        frame.extend_from_slice(uri);
        let capture = classic_pcap(&frame, 1, 0);

        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].http_uri.as_deref(), Some("/rdxr020304.dat"));
    }

    #[test]
    fn reassembles_split_http_request_line_across_out_of_order_segments() {
        let request = b"GET /split-request HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let split = 12;
        let first_sequence = 101;
        let syn = tcp_payload_frame(100, 0x02, b"");
        let second = tcp_payload_frame(first_sequence + split as u32, 0x10, &request[split..]);
        let first = tcp_payload_frame(first_sequence, 0x10, &request[..split]);
        let capture = classic_pcap_frames(&[syn, second, first]);

        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 3);
        assert_eq!(records[0].http_uri, None);
        assert_eq!(records[1].http_uri, None);
        assert_eq!(records[2].http_uri.as_deref(), Some("/split-request"));
    }

    #[test]
    fn extracts_uri_from_standard_extension_http_methods() {
        assert_eq!(
            parse_http_uri(b"M-SEARCH /device HTTP/1.1\r\n"),
            Some("/device".to_owned())
        );
    }

    #[test]
    fn parses_pcapng_udp_record_and_timestamp() {
        let frame = ethernet_ipv4_udp();
        let capture = pcapng(&frame, 1_500_000);
        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].timestamp,
            Some(CaptureTimestamp {
                seconds: 1,
                nanoseconds: 500_000_000,
            })
        );
        assert_eq!(records[0].protocol, "udp");
        assert_eq!(records[0].source_port, Some(53_000));
        assert_eq!(records[0].destination_port, Some(53));
        assert_eq!(records[0].tcp_flags, None);
    }

    #[test]
    fn preserves_missing_pcapng_simple_packet_timestamp_as_null() {
        let frame = ethernet_ipv4_udp();
        let capture = pcapng_simple_packet(&frame);
        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].timestamp, None);
        let serialized = serde_json::to_value(&records[0]).unwrap();
        assert!(serialized["timestamp"].is_null());
        assert_eq!(serialized["protocol_number"], 17);
    }

    #[test]
    fn parses_raw_ipv6_tcp() {
        let frame = ethernet_ipv6_tcp();
        let capture = classic_pcap_with_linktype(&frame[14..], 101, 2, 0);
        let records = parse_bytes(capture).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source_ip, "2001:db8::1");
        assert_eq!(records[0].destination_ip, "2001:db8::2");
        assert_eq!(records[0].protocol, "tcp");
    }

    #[test]
    fn rejects_truncated_capture() {
        let frame = ethernet_ipv4_tcp(0x02);
        let mut capture = classic_pcap(&frame, 1, 0);
        capture.pop();

        assert!(parse_bytes(capture).is_err());
    }

    #[test]
    fn rejects_unsupported_link_type() {
        let frame = ethernet_ipv4_tcp(0x02);
        let capture = classic_pcap_with_linktype(&frame, 999, 1, 0);

        assert!(matches!(
            parse_bytes(capture),
            Err(ParserError::UnsupportedLinkType(999))
        ));
    }

    fn parse_bytes(bytes: Vec<u8>) -> Result<Vec<PacketRecord>, ParserError> {
        let mut records = Vec::new();
        parse_capture(Cursor::new(bytes), |record| {
            records.push(record);
            Ok(())
        })?;
        Ok(records)
    }

    fn ethernet_ipv4_tcp(flags: u8) -> Vec<u8> {
        let mut frame = ethernet_header(0x0800);
        frame.extend_from_slice(&[
            0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 10, 198, 51, 100, 20,
        ]);
        frame.extend_from_slice(&[
            0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0,
        ]);
        frame
    }

    fn tcp_payload_frame(sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = ethernet_ipv4_tcp(flags);
        let ip_length = 40 + payload.len();
        frame[16..18].copy_from_slice(&(ip_length as u16).to_be_bytes());
        frame[38..42].copy_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ethernet_ipv4_udp() -> Vec<u8> {
        let mut frame = ethernet_header(0x0800);
        frame.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 53, 198, 51, 100, 53,
        ]);
        frame.extend_from_slice(&[0xcf, 0x08, 0, 53, 0, 8, 0, 0]);
        frame
    }

    fn ethernet_ipv6_tcp() -> Vec<u8> {
        let mut frame = ethernet_header(0x86dd);
        frame.extend_from_slice(&[0x60, 0, 0, 0, 0, 20, 6, 64]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        frame.extend_from_slice(&[0; 11]);
        frame.push(1);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        frame.extend_from_slice(&[0; 11]);
        frame.push(2);
        frame.extend_from_slice(&[
            0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0, 0, 0, 0, 0,
        ]);
        frame
    }

    fn ethernet_header(ether_type: u16) -> Vec<u8> {
        let mut frame = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame
    }

    fn classic_pcap(frame: &[u8], seconds: u32, fraction: u32) -> Vec<u8> {
        classic_pcap_with_linktype(frame, 1, seconds, fraction)
    }

    fn classic_pcap_frames(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut capture = classic_pcap(&frames[0], 1, 0);
        for frame in &frames[1..] {
            capture.extend_from_slice(&2u32.to_le_bytes());
            capture.extend_from_slice(&0u32.to_le_bytes());
            capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            capture.extend_from_slice(frame);
        }
        capture
    }

    fn classic_pcap_with_linktype(
        frame: &[u8],
        linktype: i32,
        seconds: u32,
        fraction: u32,
    ) -> Vec<u8> {
        let mut capture = Vec::new();
        capture.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        capture.extend_from_slice(&2u16.to_le_bytes());
        capture.extend_from_slice(&4u16.to_le_bytes());
        capture.extend_from_slice(&0i32.to_le_bytes());
        capture.extend_from_slice(&0u32.to_le_bytes());
        capture.extend_from_slice(&65_535u32.to_le_bytes());
        capture.extend_from_slice(&linktype.to_le_bytes());
        capture.extend_from_slice(&seconds.to_le_bytes());
        capture.extend_from_slice(&fraction.to_le_bytes());
        capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        capture.extend_from_slice(frame);
        capture
    }

    fn pcapng(frame: &[u8], ticks: u32) -> Vec<u8> {
        let padded_len = (frame.len() + 3) & !3;
        let epb_len = 32 + padded_len;
        let mut capture = Vec::new();

        capture.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        capture.extend_from_slice(&28u32.to_le_bytes());
        capture.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        capture.extend_from_slice(&1u16.to_le_bytes());
        capture.extend_from_slice(&0u16.to_le_bytes());
        capture.extend_from_slice(&u64::MAX.to_le_bytes());
        capture.extend_from_slice(&28u32.to_le_bytes());

        capture.extend_from_slice(&1u32.to_le_bytes());
        capture.extend_from_slice(&32u32.to_le_bytes());
        capture.extend_from_slice(&1u16.to_le_bytes());
        capture.extend_from_slice(&0u16.to_le_bytes());
        capture.extend_from_slice(&65_535u32.to_le_bytes());
        capture.extend_from_slice(&9u16.to_le_bytes());
        capture.extend_from_slice(&1u16.to_le_bytes());
        capture.push(6);
        capture.extend_from_slice(&[0, 0, 0]);
        capture.extend_from_slice(&0u16.to_le_bytes());
        capture.extend_from_slice(&0u16.to_le_bytes());
        capture.extend_from_slice(&32u32.to_le_bytes());

        capture.extend_from_slice(&6u32.to_le_bytes());
        capture.extend_from_slice(&(epb_len as u32).to_le_bytes());
        capture.extend_from_slice(&0u32.to_le_bytes());
        capture.extend_from_slice(&0u32.to_le_bytes());
        capture.extend_from_slice(&ticks.to_le_bytes());
        capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        capture.extend_from_slice(frame);
        capture.resize(capture.len() + padded_len - frame.len(), 0);
        capture.extend_from_slice(&(epb_len as u32).to_le_bytes());
        capture
    }

    fn pcapng_simple_packet(frame: &[u8]) -> Vec<u8> {
        let mut capture = pcapng(frame, 0);
        capture.truncate(60);

        let padded_len = (frame.len() + 3) & !3;
        let block_len = 16 + padded_len;
        capture.extend_from_slice(&3u32.to_le_bytes());
        capture.extend_from_slice(&(block_len as u32).to_le_bytes());
        capture.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        capture.extend_from_slice(frame);
        capture.resize(capture.len() + padded_len - frame.len(), 0);
        capture.extend_from_slice(&(block_len as u32).to_le_bytes());
        capture
    }
}
