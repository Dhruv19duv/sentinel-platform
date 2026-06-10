//! SENTINEL Network Threat Detection — Rust Packet Sniffer
//!
//! High-performance packet capture engine with real-time threat detection.
//! Uses memory-safe Rust with zero-cost abstractions for line-rate processing.
//! Blocking pcap calls are run on a dedicated thread via spawn_blocking to
//! prevent blocking the async runtime.

mod capture;
mod protocols;
mod analysis;
mod signatures;

use clap::Parser;
use anyhow::Result;
use tokio::sync::mpsc;
use log::{info, warn};
use std::time::Duration;

/// SENTINEL Network Threat Detection — Rust Packet Sniffer
#[derive(Parser, Debug)]
#[command(name = "sentinel-sniffer", version, about)]
struct Args {
    #[arg(short, long, default_value = "eth0")]
    interface: String,
    #[arg(short, long)]
    filter: Option<String>,
    #[arg(short, long, default_value = "json")]
    output: String,
    #[arg(long)]
    kafka_broker: Option<String>,
    #[arg(short, long)]
    pcap_output: Option<String>,
    #[arg(long, default_value = "65535")]
    snaplen: i32,
    #[arg(long, default_value = "true")]
    promiscuous: bool,
    #[arg(long, default_value = "1000")]
    read_timeout: i32,
    #[arg(long, default_value = "false")]
    ml_detection: bool,
    #[arg(long)]
    anomaly_server: Option<String>,
}

/// Packet or shutdown signal sent from capture thread to async processor
enum CaptureEvent {
    Packet(capture::RawPacket),
    Error(String),
    Shutdown,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();

    let args = Args::parse();
    info!("🚀 SENTINEL Sniffer starting on interface: {}", args.interface);

    // Build capture engine on the async side (capture::CaptureEngine::new is fast)
    let mut capture_engine = capture::CaptureEngine::new(
        &args.interface,
        args.filter.as_deref(),
        args.snaplen,
        args.promiscuous,
        args.read_timeout,
    )?;

    // Channel between blocking capture thread and async processor
    let (tx, mut rx) = mpsc::channel::<CaptureEvent>(1024);

    // Run the blocking pcap loop on a dedicated thread
    tokio::task::spawn_blocking(move || {
        loop {
            match capture_engine.next_packet() {
                Ok(Some(packet)) => {
                    if tx.blocking_send(CaptureEvent::Packet(packet)).is_err() {
                        break; // receiver dropped
                    }
                }
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    warn!("Capture error: {}", e);
                    let _ = tx.blocking_send(CaptureEvent::Error(format!("{}", e)));
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let _ = tx.blocking_send(CaptureEvent::Shutdown);
    });

    // Initialize analyzers (all Send + Sync, shared via move)
    let protocol_analyzer = protocols::ProtocolAnalyzer::new();
    let sig_engine = signatures::SignatureEngine::new();
    let anomaly_detector = args.ml_detection
        .then(|| analysis::AnomalyDetector::new(args.anomaly_server.as_deref()));
    let mut stats = analysis::CaptureStats::new();

    info!("✅ Capture engine initialized on blocking thread. Processing packets...");

    // Async processing loop — never blocks the runtime
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("🛑 Ctrl+C received. Shutting down...");
                break;
            }
            event = rx.recv() => {
                match event {
                    Some(CaptureEvent::Packet(packet)) => {
                        stats.packets_total += 1;

                        if let Some(parsed) = protocol_analyzer.analyze(&packet) {
                            stats.bytes_total += packet.header.len as u64;

                            // Signature detection
                            if let Some(threat) = sig_engine.check_signatures(&parsed) {
                                stats.threats_detected += 1;
                                let alert = analysis::Alert::from_threat(threat, &parsed);
                                emit_alert(&alert, &args.output);
                            }

                            // ML anomaly detection (fires async HTTP via tokio::spawn)
                            if let Some(ref detector) = anomaly_detector {
                                if let Some(anomaly) = detector.check_anomaly(&parsed) {
                                    stats.anomalies_detected += 1;
                                    let alert = analysis::Alert::from_anomaly(anomaly, &parsed);
                                    emit_alert(&alert, &args.output);
                                }
                            }

                            if stats.packets_total % 10000 == 0 {
                                stats.log();
                            }
                        }
                    }
                    Some(CaptureEvent::Error(e)) => {
                        warn!("Capture error: {}", e);
                    }
                    Some(CaptureEvent::Shutdown) | None => {
                        info!("🔌 Capture thread stopped.");
                        break;
                    }
                }
            }
        }
    }

    stats.log();
    info!("👋 SENTINEL Sniffer stopped. Total packets: {}", stats.packets_total);
    Ok(())
}

fn emit_alert(alert: &analysis::Alert, output: &str) {
    if matches!(output, "json" | "both") {
        if let Ok(json) = serde_json::to_string(alert) {
            println!("{}", json);
        }
    }
}
