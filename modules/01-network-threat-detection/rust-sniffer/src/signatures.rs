//! Signature-based threat detection engine
//!
//! Detects known malicious patterns in network traffic.
//! Rules map to MITRE ATT&CK techniques for standardized threat reporting.

use crate::analysis::{SignatureMatch, AlertSeverity};
use crate::protocols::ParsedPacket;

/// Signature rule for detecting known threats
struct SignatureRule {
    id: String,
    name: String,
    severity: AlertSeverity,
    description: String,
    mitre_technique: Option<String>,
    mitre_tactic: Option<String>,
    check: fn(&ParsedPacket) -> bool,
}

/// Signature-based detection engine
pub struct SignatureEngine {
    rules: Vec<SignatureRule>,
}

impl SignatureEngine {
    pub fn new() -> Self {
        let rules = Self::create_rules();
        log::info!("🔍 Loaded {} detection signatures", rules.len());
        SignatureEngine { rules }
    }

    /// Check a parsed packet against all signature rules
    pub fn check_signatures(&self, packet: &ParsedPacket) -> Option<SignatureMatch> {
        for rule in &self.rules {
            if (rule.check)(packet) {
                return Some(SignatureMatch {
                    signature_id: rule.id.clone(),
                    name: rule.name.clone(),
                    severity: rule.severity.clone(),
                    description: rule.description.clone(),
                    mitre_technique: rule.mitre_technique.clone(),
                    mitre_tactic: rule.mitre_tactic.clone(),
                });
            }
        }
        None
    }

    fn create_rules() -> Vec<SignatureRule> {
        vec![
            // T1046 - Network Service Scanning
            SignatureRule {
                id: "S001".to_string(),
                name: "Port Scan Detection".to_string(),
                severity: AlertSeverity::Medium,
                description: "Potential port scanning activity detected".to_string(),
                mitre_technique: Some("T1046".to_string()),
                mitre_tactic: Some("TA0043".to_string()),
                check: |p| {
                    p.tcp_flags.as_ref()
                        .map(|f| f.syn && !f.ack)
                        .unwrap_or(false)
                        && p.packet_size < 60
                },
            },

            // T1043 - Commonly Used Port
            SignatureRule {
                id: "S002".to_string(),
                name: "Suspicious Port Usage".to_string(),
                severity: AlertSeverity::High,
                description: "Connection to known malicious port detected".to_string(),
                mitre_technique: Some("T1043".to_string()),
                mitre_tactic: Some("TA0011".to_string()),
                check: |p| {
                    matches!(p.dst_port, 4444 | 1337 | 31337 | 6666 | 6667 | 6668 | 6669)
                },
            },

            // T1572 - Protocol Tunneling (DNS)
            SignatureRule {
                id: "S003".to_string(),
                name: "Possible DNS Tunneling".to_string(),
                severity: AlertSeverity::High,
                description: "Unusually large DNS query detected".to_string(),
                mitre_technique: Some("T1572".to_string()),
                mitre_tactic: Some("TA0011".to_string()),
                check: |p| {
                    p.protocol == "UDP"
                        && (p.dst_port == 53 || p.src_port == 53)
                        && p.packet_size > 1000
                },
            },

            // T1568 - Dynamic Resolution
            SignatureRule {
                id: "S004".to_string(),
                name: "DGA Domain Pattern".to_string(),
                severity: AlertSeverity::High,
                description: "Possible domain generation algorithm domain detected".to_string(),
                mitre_technique: Some("T1568".to_string()),
                mitre_tactic: Some("TA0011".to_string()),
                check: |p| {
                    p.dns_query.as_ref()
                        .map(|q| q.len() > 30)
                        .unwrap_or(false)
                },
            },

            // T1190 - Exploit Public-Facing Application
            SignatureRule {
                id: "S005".to_string(),
                name: "Common Web Exploit Pattern".to_string(),
                severity: AlertSeverity::Critical,
                description: "Possible web application exploit detected".to_string(),
                mitre_technique: Some("T1190".to_string()),
                mitre_tactic: Some("TA0001".to_string()),
                check: |p| {
                    p.http_path.as_ref()
                        .map(|path| {
                            path.contains("/etc/passwd")
                                || path.contains("../")
                                || path.contains("exec")
                                || path.contains("eval(")
                                || path.contains("cmd=")
                                || path.contains("union select")
                        })
                        .unwrap_or(false)
                },
            },

            // T1071 - Application Layer Protocol
            SignatureRule {
                id: "S006".to_string(),
                name: "Non-Standard HTTP Port".to_string(),
                severity: AlertSeverity::Medium,
                description: "HTTP traffic on non-standard port".to_string(),
                mitre_technique: Some("T1071".to_string()),
                mitre_tactic: Some("TA0011".to_string()),
                check: |p| {
                    p.http_method.is_some()
                        && p.dst_port != 80 && p.dst_port != 8080
                        && p.dst_port != 443 && p.dst_port != 8443
                },
            },

            // T1562 - Impair Defenses
            SignatureRule {
                id: "S007".to_string(),
                name: "Security Tool Communication".to_string(),
                severity: AlertSeverity::Low,
                description: "Traffic to known security tool domain".to_string(),
                mitre_technique: Some("T1562".to_string()),
                mitre_tactic: Some("TA0005".to_string()),
                check: |p| {
                    p.dns_query.as_ref()
                        .map(|q| {
                            q.contains("malware") || q.contains("virus")
                                || q.contains("trojan") || q.contains("ransomware")
                        })
                        .unwrap_or(false)
                },
            },

            // T1048 - Exfiltration Over Alternative Protocol
            SignatureRule {
                id: "S008".to_string(),
                name: "Data Exfiltration via ICMP".to_string(),
                severity: AlertSeverity::Critical,
                description: "Large ICMP packet — possible data exfiltration".to_string(),
                mitre_technique: Some("T1048".to_string()),
                mitre_tactic: Some("TA0010".to_string()),
                check: |p| {
                    p.protocol == "ICMP" && p.packet_size > 500
                },
            },

            // T1110 - Brute Force
            SignatureRule {
                id: "S009".to_string(),
                name: "SSH Brute Force Pattern".to_string(),
                severity: AlertSeverity::High,
                description: "Multiple SYN packets to SSH port".to_string(),
                mitre_technique: Some("T1110".to_string()),
                mitre_tactic: Some("TA0006".to_string()),
                check: |p| {
                    p.dst_port == 22
                        && p.tcp_flags.as_ref()
                            .map(|f| f.syn && !f.ack)
                            .unwrap_or(false)
                },
            },

            // T1496 - Resource Hijacking
            SignatureRule {
                id: "S010".to_string(),
                name: "Cryptominer Pool Detection".to_string(),
                severity: AlertSeverity::High,
                description: "Connection to known cryptomining pool".to_string(),
                mitre_technique: Some("T1496".to_string()),
                mitre_tactic: Some("TA0040".to_string()),
                check: |p| {
                    p.dns_query.as_ref()
                        .map(|q| {
                            q.contains("pool") || q.contains("mine")
                                || q.contains("stratum")
                        })
                        .unwrap_or(false)
                        || matches!(p.dst_port, 3333 | 4444 | 5555 | 8332 | 8333)
                },
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::{ParsedPacket, TransportProtocol, TcpFlags};

    fn make_test_packet() -> ParsedPacket {
        ParsedPacket {
            timestamp_ns: 0,
            src_ip: "192.168.1.1".to_string(),
            dst_ip: "10.0.0.1".to_string(),
            src_port: 12345,
            dst_port: 4444,
            protocol: TransportProtocol::TCP,
            packet_size: 50,
            tcp_flags: Some(TcpFlags::default()),
            tls_sni: None,
            dns_query: None,
            http_method: None,
            http_host: None,
            http_path: None,
            icmp_type: None,
            payload_entropy: 0.0,
            payload_first_bytes: vec![],
        }
    }

    #[test]
    fn test_suspicious_port() {
        let engine = SignatureEngine::new();
        let packet = make_test_packet();
        let result = engine.check_signatures(&packet);
        assert!(result.is_some());
        assert_eq!(result.unwrap().id, "S002");
    }

    #[test]
    fn test_no_match() {
        let engine = SignatureEngine::new();
        let packet = ParsedPacket {
            dst_port: 80,
            ..make_test_packet()
        };
        let result = engine.check_signatures(&packet);
        assert!(result.is_none());
    }
}
