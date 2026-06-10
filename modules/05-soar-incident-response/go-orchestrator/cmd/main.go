package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

type Incident struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	SourceIP    string `json:"source_ip"`
	AlertType   string `json:"alert_type"`
	Description string `json:"description"`
	CreatedAt   string `json:"created_at"`
}

type PlaybookResult struct {
	Playbook  string `json:"playbook"`
	Incident  string `json:"incident"`
	Success   bool   `json:"success"`
	Summary   string `json:"summary"`
}

type SOARHandler struct {
	incidents    []Incident
	results      []PlaybookResult
	playbooks    map[string]string
}

func NewSOARHandler() *SOARHandler {
	return &SOARHandler{
		incidents: make([]Incident, 0),
		results:   make([]PlaybookResult, 0),
		playbooks: map[string]string{
			"c2_blocking": "Block C2 communication channels",
			"port_scan":   "Investigate and block scanning source",
			"malware":     "Contain and remediate malware infection",
		},
	}
}

func (h *SOARHandler) handleCreateIncident(w http.ResponseWriter, r *http.Request) {
	var inc Incident
	if err := json.NewDecoder(r.Body).Decode(&inc); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}
	inc.ID = fmt.Sprintf("INC-%d", time.Now().Unix())
	inc.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	h.incidents = append(h.incidents, inc)

	// Auto-assign playbook
	result := PlaybookResult{
		Playbook: "auto_assigned",
		Incident: inc.ID,
		Success:  true,
		Summary:  fmt.Sprintf("Incident created: %s [%s]", inc.Title, inc.Severity),
	}
	h.results = append(h.results, result)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"incident": inc,
		"result":   result,
	})
}

func (h *SOARHandler) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"incidents": h.incidents,
		"total":     len(h.incidents),
	})
}

func (h *SOARHandler) handleStats(w http.ResponseWriter, r *http.Request) {
	sevCount := map[string]int{}
	for _, inc := range h.incidents {
		sevCount[inc.Severity]++
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"active_incidents":  len(h.incidents),
		"total_executions":  len(h.results),
		"playbooks":         h.playbooks,
		"severity_counts":   sevCount,
		"uptime_seconds":    time.Now().Unix(),
	})
}

func (h *SOARHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "healthy",
		"service": "soar-orchestrator",
		"version": "1.0.0",
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8200"
	}

	handler := NewSOARHandler()

	http.HandleFunc("/api/v1/soar/incidents", handler.handleListIncidents)
	http.HandleFunc("/api/v1/soar/incidents/create", handler.handleCreateIncident)
	http.HandleFunc("/api/v1/soar/stats", handler.handleStats)
	http.HandleFunc("/health", handler.handleHealth)

	log.Printf("SENTINEL SOAR Orchestrator on :%s", port)
	log.Printf("  Playbooks: c2_blocking, port_scan, malware")
	log.Printf("  Endpoints: /api/v1/soar/incidents, /health")

	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
