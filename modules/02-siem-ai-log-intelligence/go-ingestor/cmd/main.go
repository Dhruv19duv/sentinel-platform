package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
)

type LogEvent struct {
	ID         string                 `json:"id"`
	Timestamp  string                 `json:"timestamp"`
	Source     string                 `json:"source"`
	SourceType string                 `json:"source_type"`
	Message    string                 `json:"message"`
	Severity   string                 `json:"severity"`
	RawData    map[string]interface{} `json:"raw_data,omitempty"`
}

type SIEMIngestor struct {
	eventsCount int64
	startTime   time.Time
	port        string
	buffer      []LogEvent
}

func NewSIEMIngestor(port string) *SIEMIngestor {
	return &SIEMIngestor{startTime: time.Now(), port: port, buffer: make([]LogEvent, 0, 10000)}
}

func (s *SIEMIngestor) ingestHandler(w http.ResponseWriter, r *http.Request) {
	var events []LogEvent
	if err := json.NewDecoder(r.Body).Decode(&events); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}
	for i := range events {
		events[i].ID = uuid.New().String()
		events[i].Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	atomic.AddInt64(&s.eventsCount, int64(len(events)))
	s.buffer = append(s.buffer, events...)
	if len(s.buffer) > 10000 {
		s.buffer = s.buffer[len(s.buffer)-10000:]
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "success", "events_ingested": len(events),
	})
}

func (s *SIEMIngestor) statsHandler(w http.ResponseWriter, r *http.Request) {
	uptime := time.Since(s.startTime).Seconds()
	eps := float64(atomic.LoadInt64(&s.eventsCount)) / uptime
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"events_received": atomic.LoadInt64(&s.eventsCount),
		"events_per_second": eps,
		"uptime_seconds": uptime,
	})
}

func (s *SIEMIngestor) healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "healthy", "service": "siem-ingestor", "version": "1.0.0",
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8100"
	}
	ingestor := NewSIEMIngestor(port)

	http.HandleFunc("/api/v1/siem/ingest", ingestor.ingestHandler)
	http.HandleFunc("/api/v1/siem/stats", ingestor.statsHandler)
	http.HandleFunc("/health", ingestor.healthHandler)

	srv := &http.Server{Addr: fmt.Sprintf(":%s", port), Handler: nil}
	go func() {
		log.Printf("SENTINEL SIEM Ingestor on :%s", port)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}
