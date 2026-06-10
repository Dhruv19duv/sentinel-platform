//! Network protocol analyzer
//!
//! Parses raw packets into structured protocol data for threat analysis.
//! Supports: Ethernet, IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS SNI

use serde::{Deserialize, Serialize};
use crate::capture::RawPacket;

/// Parsed protocol information from a raw packet
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedPacket {
    pub timestamp_ns: i64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: TransportProtocol,
    pub packet_size: u32,
    pub tcp_flags: Option<TcpFlags>,
    pub tls_sni: Option<String>,
    pub dns_query: Option<String>,
    pub http_method: Option<String>,
    pub http_host: Option<String>,
    pub http_path: Option<String>,
    pub icmp_type: Option<u8>,
    pub payload_entropy: f64,
    pub payload_first_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportProtocol {
    TCP,
    UDP,
    ICMP,
    ICMPv6,
    Other(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl std::fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportProtocol::TCP => write!(f, "TCP"),
            TransportProtocol::UDP => write!(f, "UDP"),
            TransportProtocol::ICMP => write!(f, "ICMP"),
            TransportProtocol::ICMPv6 => write!(f, "ICMPv6"),
            TransportProtocol::Other(n) => write!(f, "IP-{}", n),
        }
    }
}

/// Protocol analyzer for parsing packets
pub struct ProtocolAnalyzer {
    // Cached parsers
}

impl ProtocolAnalyzer {
    pub fn new() -> Self {
        ProtocolAnalyzer {}
    }

    /// Analyze a raw packet and extract protocol information
    pub fn analyze(&self, packet: &RawPacket) -> Option<ParsedPacket> {
        if packet.data.len() < 14 {
            return None; // Minimum Ethernet header
        }

        let eth_type = u16::from_be_bytes([packet.data[12], packet.data[13]]);

        match eth_type {
            0x0800 => self.parse_ipv4(packet),
            0x86DD => self.parse_ipv6(packet),
            _ => None, // Non-IP packet
        }
    }

    fn parse_ipv4(&self, packet: &RawPacket) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < 34 {
            return None; // Ethernet (14) + IPv4 min (20)
        }

        let version_ihl = data[14];
        let ihl = (version_ihl & 0x0F) as usize * 4;
        if ihl < 20 || data.len() < 14 + ihl {
            return None;
        }

        let src_ip = std::net::Ipv4Addr::new(
            data[26], data[27], data[28], data[29]
        ).to_string();

        let dst_ip = std::net::Ipv4Addr::new(
            data[30], data[31], data[32], data[33]
        ).to_string();

        let protocol_num = data[23];
        let payload_start = 14 + ihl;

        match protocol_num {
            6 => self.parse_tcp(packet, &src_ip, &dst_ip, payload_start),
            17 => self.parse_udp(packet, &src_ip, &dst_ip, payload_start),
            1 => self.parse_icmp(packet, &src_ip, &dst_ip, payload_start),
            _ => {
                Some(ParsedPacket {
                    timestamp_ns: packet.timestamp_ns,
                    src_ip,
                    dst_ip,
                    src_port: 0,
                    dst_port: 0,
                    protocol: TransportProtocol::Other(protocol_num),
                    packet_size: packet.data.len() as u32,
                    tcp_flags: None,
                    tls_sni: None,
                    dns_query: None,
                    http_method: None,
                    http_host: None,
                    http_path: None,
                    icmp_type: None,
                    payload_entropy: 0.0,
                    payload_first_bytes: vec![],
                })
            }
        }
    }

    fn parse_ipv6(&self, packet: &RawPacket) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < 54 {
            return None; // Ethernet (14) + IPv6 (40)
        }

        let src_ip = std::net::Ipv6Addr::from([
            data[22], data[23], data[24], data[25],
            data[26], data[27], data[28], data[29],
            data[30], data[31], data[32], data[33],
            data[34], data[35], data[36], data[37],
        ]).to_string();

        let dst_ip = std::net::Ipv6Addr::from([
            data[38], data[39], data[40], data[41],
            data[42], data[43], data[44], data[45],
            data[46], data[47], data[48], data[49],
            data[50], data[51], data[52], data[53],
        ]).to_string();

        let protocol_num = data[20];
        let payload_start = 54; // eth + ipv6

        match protocol_num {
            6 => self.parse_tcp(packet, &src_ip, &dst_ip, payload_start),
            17 => self.parse_udp(packet, &src_ip, &dst_ip, payload_start),
            58 => self.parse_icmpv6(packet, &src_ip, &dst_ip, payload_start),
            _ => Some(ParsedPacket { .. })
        }
    }

    fn parse_tcp(&self, packet: &RawPacket, src_ip: &str, dst_ip: &str,
                 payload_start: usize) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < payload_start + 20 {
            return None;
        }

        let src_port = u16::from_be_bytes([data[payload_start], data[payload_start + 1]]);
        let dst_port = u16::from_be_bytes([data[payload_start + 2], data[payload_start + 3]]);
        let flags_byte = data[payload_start + 13];
        let data_offset = ((data[payload_start + 12] >> 4) * 4) as usize;
        let tcp_payload_start = payload_start + data_offset;

        let tcp_flags = TcpFlags {
            syn: (flags_byte & 0x02) != 0,
            ack: (flags_byte & 0x10) != 0,
            fin: (flags_byte & 0x01) != 0,
            rst: (flags_byte & 0x04) != 0,
            psh: (flags_byte & 0x08) != 0,
            urg: (flags_byte & 0x20) != 0,
        };

        let tls_sni = if dst_port == 443 || src_port == 443 {
            self.extract_tls_sni(data, tcp_payload_start)
        } else {
            None
        };

        let (http_method, http_host, http_path) = if dst_port == 80 || src_port == 80 {
            self.extract_http(data, tcp_payload_start)
        } else {
            (None, None, None)
        };

        let payload = if tcp_payload_start < data.len() {
            &data[tcp_payload_start..]
        } else {
            &[]
        };

        Some(ParsedPacket {
            timestamp_ns: packet.timestamp_ns,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            protocol: TransportProtocol::TCP,
            packet_size: packet.data.len() as u32,
            tcp_flags: Some(tcp_flags),
            tls_sni,
            dns_query: None,
            http_method,
            http_host,
            http_path,
            icmp_type: None,
            payload_entropy: calculate_entropy(payload),
            payload_first_bytes: payload.iter().take(20).cloned().collect(),
        })
    }

    fn parse_udp(&self, packet: &RawPacket, src_ip: &str, dst_ip: &str,
                 payload_start: usize) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < payload_start + 8 {
            return None;
        }

        let src_port = u16::from_be_bytes([data[payload_start], data[payload_start + 1]]);
        let dst_port = u16::from_be_bytes([data[payload_start + 2], data[payload_start + 3]]);
        let udp_len = u16::from_be_bytes([data[payload_start + 4], data[payload_start + 5]]) as usize;
        let udp_payload_start = payload_start + 8;

        let dns_query = if dst_port == 53 || src_port == 53 {
            self.extract_dns_query(data, udp_payload_start)
        } else {
            None
        };

        let payload = if udp_payload_start < data.len() {
            &data[udp_payload_start..std::cmp::min(data.len(), payload_start + udp_len)]
        } else {
            &[]
        };

        Some(ParsedPacket {
            timestamp_ns: packet.timestamp_ns,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            protocol: TransportProtocol::UDP,
            packet_size: packet.data.len() as u32,
            tcp_flags: None,
            tls_sni: None,
            dns_query,
            http_method: None,
            http_host: None,
            http_path: None,
            icmp_type: None,
            payload_entropy: calculate_entropy(payload),
            payload_first_bytes: payload.iter().take(20).cloned().collect(),
        })
    }

    fn parse_icmp(&self, packet: &RawPacket, src_ip: &str, dst_ip: &str,
                  payload_start: usize) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < payload_start + 4 {
            return None;
        }

        let icmp_type = data[payload_start];

        Some(ParsedPacket {
            timestamp_ns: packet.timestamp_ns,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port: 0,
            dst_port: 0,
            protocol: TransportProtocol::ICMP,
            packet_size: packet.data.len() as u32,
            tcp_flags: None,
            tls_sni: None,
            dns_query: None,
            http_method: None,
            http_host: None,
            http_path: None,
            icmp_type: Some(icmp_type),
            payload_entropy: 0.0,
            payload_first_bytes: vec![],
        })
    }

    fn parse_icmpv6(&self, packet: &RawPacket, src_ip: &str, dst_ip: &str,
                    payload_start: usize) -> Option<ParsedPacket> {
        let data = &packet.data;
        if data.len() < payload_start + 4 {
            return None;
        }

        let icmp_type = data[payload_start];

        Some(ParsedPacket {
            timestamp_ns: packet.timestamp_ns,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port: 0,
            dst_port: 0,
            protocol: TransportProtocol::ICMPv6,
            packet_size: packet.data.len() as u32,
            tcp_flags: None,
            tls_sni: None,
            dns_query: None,
            http_method: None,
            http_host: None,
            http_path: None,
            icmp_type: Some(icmp_type),
            payload_entropy: 0.0,
            payload_first_bytes: vec![],
        })
    }

    /// Extract TLS SNI from ClientHello handshake message
    /// Parses the TLS record layer, handshake header, and SNI extension (type 0)
    /// Reference: RFC 6066 Section 3, RFC 8446 Section 4.2
    fn extract_tls_sni(&self, data: &[u8], payload_start: usize) -> Option<String> {
        // Minimum: TLS Record (5) + Handshake Header (4) + ClientHello (38 min)
        if data.len() < payload_start + 47 {
            return None;
        }

        // --- TLS Record Layer ---
        // Byte 0: Content Type (0x16 = Handshake)
        if data[payload_start] != 0x16 {
            return None;
        }
        // Bytes 1-2: Protocol Version (0x0301 TLS 1.0, 0x0303 TLS 1.2, 0x0304 TLS 1.3)
        let record_version = u16::from_be_bytes([data[payload_start + 1], data[payload_start + 2]]);
        if record_version < 0x0301 || record_version > 0x0304 {
            return None;
        }
        // Bytes 3-4: Record length
        let record_len = u16::from_be_bytes([data[payload_start + 3], data[payload_start + 4]]) as usize;
        if record_len < 4 {
            return None;
        }

        // --- Handshake Protocol ---
        let hs_start = payload_start + 5;
        if data.len() < hs_start + 4 {
            return None;
        }
        // Byte 0: Handshake Type (0x01 = ClientHello)
        if data[hs_start] != 0x01 {
            return None;
        }
        // Bytes 1-3: Handshake length (3 bytes, big-endian)
        let hs_len = ((data[hs_start + 1] as usize) << 16)
            | ((data[hs_start + 2] as usize) << 8)
            | (data[hs_start + 3] as usize);
        if hs_len < 34 {
            return None;
        }

        // --- ClientHello ---
        let ch_start = hs_start + 4;
        if data.len() < ch_start + 34 {
            return None;
        }
        // Bytes 0-1: Client Version
        // Bytes 2-33: Random (32 bytes)
        // Byte 34+: Session ID (length-prefixed)
        let mut pos = ch_start + 34;
        if pos >= data.len() { return None; }
        
        // Skip Session ID
        let session_id_len = data[pos] as usize;
        pos += 1 + session_id_len;
        if pos + 2 > data.len() { return None; }
        
        // Skip Cipher Suites
        let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + cipher_suites_len;
        if pos + 1 > data.len() { return None; }
        
        // Skip Compression Methods
        let comp_methods_len = data[pos] as usize;
        pos += 1 + comp_methods_len;
        
        // --- Extensions ---
        if pos + 2 > data.len() { return None; }
        let ext_total_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_total_len;
        
        // Iterate through extensions looking for SNI (type 0)
        while pos + 4 <= ext_end && pos + 4 <= data.len() {
            let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            
            // Extension type 0 = Server Name Indication (SNI)
            if ext_type == 0x0000 && ext_len > 5 && pos + 5 <= data.len() {
                // SNI list length (2 bytes) + ServerName type (1 byte) + name length (2 bytes)
                let name_list_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                if name_list_len > 3 && pos + 3 <= data.len() {
                    let sni_type = data[pos + 2];
                    // Type 0x00 = host_name
                    if sni_type == 0x00 {
                        let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
                        if name_len > 0 && pos + 5 + name_len <= data.len() {
                            if let Ok(sni) = std::str::from_utf8(&data[pos + 5..pos + 5 + name_len]) {
                                return Some(sni.to_string());
                            }
                        }
                    }
                }
                break;
            }
            
            pos += ext_len;
        }
        
        None
    }

    /// Extract HTTP method, host, and path
    fn extract_http(&self, data: &[u8], payload_start: usize) -> (Option<String>, Option<String>, Option<String>) {
        if payload_start >= data.len() {
            return (None, None, None);
        }
        let payload = &data[payload_start..];
        let payload_str = std::str::from_utf8(payload).ok()?;

        // Simple HTTP request parsing
        let method = if payload_str.starts_with("GET") {
            Some("GET".to_string())
        } else if payload_str.starts_with("POST") {
            Some("POST".to_string())
        } else if payload_str.starts_with("PUT") {
            Some("PUT".to_string())
        } else if payload_str.starts_with("DELETE") {
            Some("DELETE".to_string())
        } else {
            None
        };

        let path = method.as_ref().and_then(|_| {
            payload_str.split_whitespace().nth(1).map(|s| s.to_string())
        });

        let host = payload_str.lines()
            .find(|l| l.to_uppercase().starts_with("HOST:"))
            .and_then(|l| l.split(':').nth(1).map(|h| h.trim().to_string()));

        (method, host, path)
    }

    /// Extract DNS query name
    fn extract_dns_query(&self, data: &[u8], payload_start: usize) -> Option<String> {
        if data.len() < payload_start + 12 {
            return None;
        }
        // DNS header: ID(2) + Flags(2) + QDCOUNT(2) + ANCOUNT(2) + NSCOUNT(2) + ARCOUNT(2)
        let questions = u16::from_be_bytes([data[payload_start + 4], data[payload_start + 5]]);
        if questions == 0 {
            return None;
        }
        // Parse first query name (sequence of length-prefixed labels)
        let mut pos = payload_start + 12;
        let mut domain = String::new();
        loop {
            if pos >= data.len() {
                return None;
            }
            let label_len = data[pos] as usize;
            if label_len == 0 {
                break;
            }
            if !domain.is_empty() {
                domain.push('.');
            }
            pos += 1;
            if pos + label_len > data.len() {
                return None;
            }
            if let Ok(label) = std::str::from_utf8(&data[pos..pos + label_len]) {
                domain.push_str(label);
            }
            pos += label_len;
        }
        if domain.is_empty() { None } else { Some(domain) }
    }
}

/// Calculate Shannon entropy of a byte slice
fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &byte in data {
        freq[byte as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in freq.iter() {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
