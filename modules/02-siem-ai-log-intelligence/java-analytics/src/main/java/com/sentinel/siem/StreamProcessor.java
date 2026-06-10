package com.sentinel.siem;

import org.apache.kafka.common.serialization.Serdes;
import org.apache.kafka.streams.*;
import org.apache.kafka.streams.kstream.*;

import java.time.Duration;
import java.util.Properties;

public class StreamProcessor {
    public static void main(String[] args) {
        Properties props = new Properties();
        props.put(StreamsConfig.APPLICATION_ID_CONFIG, "sentinel-siem-analytics");
        props.put(StreamsConfig.BOOTSTRAP_SERVERS_CONFIG, "localhost:9092");
        props.put(StreamsConfig.DEFAULT_KEY_SERDE_CLASS_CONFIG, Serdes.String().getClass());
        props.put(StreamsConfig.DEFAULT_VALUE_SERDE_CLASS_CONFIG, Serdes.String().getClass());
        props.put(StreamsConfig.COMMIT_INTERVAL_MS_CONFIG, 100);

        StreamsBuilder builder = new StreamsBuilder();
        KStream<String, String> source = builder.stream("siem-events");

        source.groupByKey()
              .windowedBy(TimeWindows.of(Duration.ofMinutes(1)))
              .count()
              .toStream()
              .foreach((key, value) -> {
                  if (value > 1000) {
                      System.out.printf("[ALERT] High event rate from %s: %d events/min%n", key, value);
                  }
              });

        source.filter((key, value) -> value != null && value.contains("\"severity\":\"critical\""))
              .foreach((key, value) -> System.out.printf("[CRITICAL] %s%n", value));

        Topology topology = builder.build();
        KafkaStreams streams = new KafkaStreams(topology, props);
        streams.start();

        Runtime.getRuntime().addShutdownHook(new Thread(streams::close));
        System.out.println("SENTINEL SIEM Stream Processor started.");
    }
}
