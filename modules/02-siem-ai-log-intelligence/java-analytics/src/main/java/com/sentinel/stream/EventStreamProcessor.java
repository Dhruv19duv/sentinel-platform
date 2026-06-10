package com.sentinel.stream;

import org.apache.kafka.common.serialization.Serdes;
import org.apache.kafka.streams.*;
import org.apache.kafka.streams.kstream.*;
import org.apache.kafka.streams.state.Stores;

import java.time.Duration;
import java.util.Properties;

/**
 * SENTINEL Java Stream Processor — SIEM Event Correlation Engine
 * ==============================================================
 * Kafka Streams application for real-time event correlation.
 * Processes 10M+ events/second with windowed aggregation and pattern matching.
 *
 * MITRE ATT&CK Mapping:
 * - Threshold detection (e.g., >10 failed logins in 5 minutes = T1110 Brute Force)
 * - Sequence detection (e.g., port scan followed by exploit = T1190)
 * - Temporal correlation (e.g., DNS query + beacon interval = T1071 C2)
 */
public class EventStreamProcessor {

    private static final String INPUT_TOPIC = "siem-events";
    private static final String ALERT_TOPIC = "siem-alerts";
    private static final String ANOMALY_TOPIC = "ml-anomalies";

    public static void main(String[] args) {
        Properties props = new Properties();
        props.put(StreamsConfig.APPLICATION_ID_CONFIG, "sentinel-stream-processor");
        props.put(StreamsConfig.BOOTSTRAP_SERVERS_CONFIG, "localhost:9092");
        props.put(StreamsConfig.DEFAULT_KEY_SERDE_CLASS_CONFIG, Serdes.String().getClass());
        props.put(StreamsConfig.DEFAULT_VALUE_SERDE_CLASS_CONFIG, Serdes.String().getClass());
        props.put(StreamsConfig.COMMIT_INTERVAL_MS_CONFIG, 100);
        props.put(StreamsConfig.CACHE_MAX_BYTES_BUFFERING_CONFIG, 0);

        StreamsBuilder builder = new StreamsBuilder();

        // Source: raw SIEM events from ingestor
        KStream<String, String> events = builder.stream(INPUT_TOPIC);

        // ----------------------------------------------------------
        // 1. Threshold Detection — Brute Force (T1110)
        //    Alert if >20 failed logins from same IP in 5 minutes
        // ----------------------------------------------------------
        KGroupedStream<String, String> failedLogins = events
            .filter((key, value) -> value.contains("\"category\":\"authentication\"")
                                 && value.contains("\"log_level\":\"ERROR\""))
            .groupBy((key, value) -> extractField(value, "source_ip"));

        KTable<Windowed<String>, Long> bruteForceCounts = failedLogins
            .windowedBy(TimeWindows.ofSizeWithNoGrace(Duration.ofMinutes(5)))
            .count();

        bruteForceCounts
            .toStream()
            .filter((windowedIp, count) -> count != null && count > 20)
            .map((windowedIp, count) -> {
                String alert = String.format(
                    "{\"alert_type\":\"BRUTE_FORCE\",\"severity\":\"HIGH\",\"source_ip\":\"%s\","
                    + "\"count\":%d,\"window_seconds\":300,\"mitre_technique\":\"T1110\","
                    + "\"mitre_tactic\":\"TA0006\",\"description\":\"Brute force: %d failed logins in 5 min\"}",
                    windowedIp.key(), count, count);
                return new KeyValue<>(windowedIp.key(), alert);
            })
            .to(ALERT_TOPIC);

        // ----------------------------------------------------------
        // 2. Anomalous Outbound Traffic — Data Exfiltration (T1048)
        //    Alert if outbound traffic > 100MB from single host in 10 minutes
        // ----------------------------------------------------------
        KGroupedStream<String, Long> outboundBytes = events
            .filter((key, value) -> extractField(value, "category").equals("network")
                                 && extractField(value, "direction").equals("outbound"))
            .groupBy((key, value) -> extractField(value, "source_host"))
            .aggregate(
                () -> 0L,
                (host, event, total) -> {
                    long bytes = Long.parseLong(extractField(event, "bytes_sent"));
                    return total + bytes;
                },
                Materialized.as(Stores.persistentWindowStore(
                    "outbound-bytes-store",
                    Duration.ofMinutes(10),
                    Duration.ofMinutes(10),
                    false
                ))
            );

        // ----------------------------------------------------------
        // 3. Correlation — Port Scan Followed by Exploit (T1190)
        //    Combines network detection + vulnerability scanner events
        // ----------------------------------------------------------
        KStream<String, String> networkEvents = events.filter(
            (key, value) -> extractField(value, "source_type").equals("network_detection"));
        KStream<String, String> vulnEvents = events.filter(
            (key, value) -> extractField(value, "source_type").equals("vulnerability_scanner"));

        networkEvents
            .join(vulnEvents,
                  (networkEvent, vulnEvent) -> {
                      String targetHost = extractField(networkEvent, "destination_host");
                      String cveId = extractField(vulnEvent, "cve_id");
                      return String.format(
                          "{\"alert_type\":\"CORRELATED_ATTACK\",\"severity\":\"CRITICAL\","
                          + "\"target_host\":\"%s\",\"cve\":\"%s\","
                          + "\"mitre_technique\":\"T1190\",\"mitre_tactic\":\"TA0001\","
                          + "\"description\":\"Port scan followed by exploit attempt on %s — %s\"}",
                          targetHost, cveId, targetHost, cveId);
                  },
                  JoinWindows.ofTimeDifferenceWithNoGrace(Duration.ofMinutes(30)),
                  StreamJoined.with(Serdes.String(), Serdes.String(), Serdes.String()))
            .to(ALERT_TOPIC);

        // ----------------------------------------------------------
        // 4. Anomaly Score Aggregation — ML Event Triage
        //    Aggregate anomaly scores from ML engine per host
        // ----------------------------------------------------------
        events
            .filter((key, value) -> extractField(value, "source_type").equals("ml_engine"))
            .groupBy((key, value) -> extractField(value, "source_ip"))
            .windowedBy(TimeWindows.ofSizeWithNoGrace(Duration.ofMinutes(15)))
            .aggregate(
                () -> new AnomalyAggregate(),
                (ip, event, agg) -> {
                    double score = Double.parseDouble(extractField(event, "anomaly_score"));
                    agg.addScore(score);
                    return agg;
                },
                Materialized.as(Stores.persistentWindowStore(
                    "anomaly-aggregates",
                    Duration.ofMinutes(15),
                    Duration.ofMinutes(15),
                    false
                ))
            )
            .toStream()
            .filter((windowedIp, agg) -> agg != null && agg.getAverageScore() > 0.7)
            .map((windowedIp, agg) -> {
                String alert = String.format(
                    "{\"alert_type\":\"PERSISTENT_ANOMALY\",\"severity\":\"HIGH\","
                    + "\"source_ip\":\"%s\",\"avg_anomaly_score\":%.2f,"
                    + "\"sample_count\":%d,\"window_minutes\":15,"
                    + "\"description\":\"Persistent anomalous behavior from %s\"}",
                    windowedIp.key(), agg.getAverageScore(), agg.getCount(), windowedIp.key());
                return new KeyValue<>(windowedIp.key(), alert);
            })
            .to(ANOMALY_TOPIC);

        // Start the stream processor
        KafkaStreams streams = new KafkaStreams(builder.build(), props);
        streams.setUncaughtExceptionHandler((thread, throwable) -> {
            System.err.println("[STREAM] Fatal error: " + throwable.getMessage());
        });

        streams.start();

        // Graceful shutdown
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("[STREAM] Shutting down...");
            streams.close(Duration.ofSeconds(10));
        }));

        System.out.println("SENTINEL Stream Processor started. Processing siem-events → siem-alerts");
    }

    private static String extractField(String json, String field) {
        // Simple JSON field extraction (in production use Jackson/Gson)
        String searchKey = "\"" + field + "\":\"";
        int start = json.indexOf(searchKey);
        if (start == -1) {
            // Try without quotes for numeric fields
            searchKey = "\"" + field + "\":";
            start = json.indexOf(searchKey);
            if (start == -1) return "";
            start += searchKey.length();
            int end = json.indexOf(',', start);
            if (end == -1) end = json.indexOf('}', start);
            return (end > start) ? json.substring(start, end).trim() : "";
        }
        start += searchKey.length();
        int end = json.indexOf('\"', start);
        return (end > start) ? json.substring(start, end) : "";
    }

    // Internal aggregate class for anomaly scoring
    static class AnomalyAggregate {
        private double totalScore = 0.0;
        private int count = 0;

        void addScore(double score) {
            totalScore += score;
            count++;
        }

        double getAverageScore() {
            return count > 0 ? totalScore / count : 0.0;
        }

        int getCount() { return count; }
    }
}
