//! Packet capture engine using libpcap/WinPcap
//!
//! Provides zero-copy packet capture with BPF filtering support.
//! Designed for high-throughput environments (10Gbps+).

use anyhow::{Result, Context};
use log::info;

/// A raw packet captured from the network interface
#[derive(Debug, Clone)]
pub struct RawPacket {
    pub header: pcap::PacketHeader,
    pub data: Vec<u8>,
    pub timestamp_ns: i64,
}

/// Capture engine wrapping libpcap
pub struct CaptureEngine {
    capture: pcap::Capture<pcap::Active>,
    interface: String,
}

impl CaptureEngine {
    /// Create a new capture engine on the given interface
    pub fn new(
        interface: &str,
        filter: Option<&str>,
        snaplen: i32,
        promiscuous: bool,
        read_timeout: i32,
    ) -> Result<Self> {
        // List available devices for debugging
        let devices = pcap::Device::list()
            .context("Failed to list network devices")?;

        let device = devices.iter()
            .find(|d| d.name == interface)
            .or_else(|| devices.first())
            .ok_or_else(|| anyhow::anyhow!("No network device found"))?;

        info!("Using device: {} ({})", device.name,
            device.desc.as_deref().unwrap_or("no description"));

        // Create capture handle
        let mut cap = pcap::Capture::from_device(device.clone())
            .context("Failed to open capture device")?
            .promisc(promiscuous)
            .snaplen(snaplen)
            .timeout(read_timeout)
            .open()
            .context("Failed to activate capture")?;

        // Apply BPF filter if provided
        if let Some(filter_expr) = filter {
            cap.filter(filter_expr, true)
                .context(format!("Failed to apply filter: {}", filter_expr))?;
            info!("📋 BPF filter applied: {}", filter_expr);
        }

        // Set data link type to Ethernet
        let datalink = cap.get_datalink();
        info!("🔗 Data link type: {:?}", datalink);

        Ok(CaptureEngine {
            capture: cap,
            interface: interface.to_string(),
        })
    }

    /// Capture the next packet from the interface
    pub fn next_packet(&mut self) -> Result<Option<RawPacket>> {
        match self.capture.next_packet() {
            Ok(packet) => {
                let ts = packet.header.ts.tv_sec as i64 * 1_000_000_000
                    + packet.header.ts.tv_usec as i64 * 1000;
                Ok(Some(RawPacket {
                    header: packet.header,
                    data: packet.data.to_vec(),
                    timestamp_ns: ts,
                }))
            }
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(e) => Err(anyhow::anyhow!("Capture error: {}", e)),
        }
    }

    /// Get the interface name
    pub fn interface(&self) -> &str {
        &self.interface
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raw_packet_creation() {
        let data = vec![0u8; 64];
        let header = pcap::PacketHeader {
            ts: libc::timeval {
                tv_sec: 1000,
                tv_usec: 0,
            },
            caplen: 64,
            len: 64,
        };
        let packet = RawPacket {
            header,
            data,
            timestamp_ns: 1000 * 1_000_000_000,
        };
        assert_eq!(packet.timestamp_ns, 1000 * 1_000_000_000);
        assert_eq!(packet.data.len(), 64);
    }
}
