package model

import "time"

type LogEvent struct {
	ID         string                 `json:"id"`
	Timestamp  string                 `json:"timestamp"`
	Source     string                 `json:"source"`
	SourceType string                 `json:"source_type"`
	Message    string                 `json:"message"`
	Severity   string                 `json:"severity"`
	RawData    map[string]interface{} `json:"raw_data,omitempty"`
}

type IngestStats struct {
	EventsReceived  int64   `json:"events_received"`
	EventsPerSecond float64 `json:"events_per_second"`
	UptimeSeconds   float64 `json:"uptime_seconds"`
	ActiveSources   int     `json:"active_sources"`
	BufferSize      int     `json:"buffer_size"`
}

type HealthResponse struct {
	Status    string `json:"status"`
	Service   string `json:"service"`
	Version   string `json:"version"`
	Timestamp string `json:"timestamp"`
}
