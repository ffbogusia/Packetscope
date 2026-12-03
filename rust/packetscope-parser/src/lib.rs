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
                            &mut emit,
                            &mut emitted,
                        )?;
                    }
                    PcapBlockOwned::NG(block) => match block {
                        Block::SectionHeader(_) => interfaces.clear(),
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
    emit: &mut F,
    emitted: &mut usize,
) -> Result<(), ParserError>
where
    F: FnMut(PacketRecord) -> io::Result<()>,
{
    let packet = parse_packet(bytes, linktype)?;
    if let Some(mut record) = packet {
        record.timestamp = timestamp;
        emit(record).map_err(ParserError::Output)?;
        *emitted += 1;
    }
    Ok(())
}

fn parse_packet(bytes: &[u8], linktype: Linktype) -> Result<Option<PacketRecord>, ParserError> {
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

    let (protocol, protocol_number, source_port, destination_port, tcp_flags, http_uri) =
        match packet.transport.as_ref() {
            Some(TransportSlice::Tcp(tcp)) => {
                let header = tcp.slice();
                let flags = tcp_flags(header);
                (
                    "tcp".to_owned(),
                    6,
                    Some(tcp.source_port()),
                    Some(tcp.destination_port()),
                    Some(flags),
                    parse_http_uri(tcp.payload()),
                )
            }
            Some(TransportSlice::Udp(udp)) => (
                "udp".to_owned(),
                17,
                Some(udp.source_port()),
                Some(udp.destination_port()),
                None,
                None,
            ),
            Some(TransportSlice::Icmpv4(_)) => ("icmp".to_owned(), 1, None, None, None, None),
            Some(TransportSlice::Icmpv6(_)) => ("icmpv6".to_owned(), 58, None, None, None, None),
            Some(TransportSlice::Igmp(_)) => ("igmp".to_owned(), 2, None, None, None, None),
            None => (
                format!("ip-{ip_protocol}"),
                ip_protocol,
                None,
                None,
                None,
                None,
            ),
        };

    Ok(Some(PacketRecord {
        timestamp: None,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        protocol,
        protocol_number,
        tcp_flags,
        http_uri,
    }))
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
