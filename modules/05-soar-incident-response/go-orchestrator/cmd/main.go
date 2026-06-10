package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type Incident struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Playbook  string    `json:"playbook"`
	CreatedAt time.Time `json:"created_at"`
}

type Playbook struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Steps   []PlaybookStep  `json:"steps"`
	Version string          `json:"version"`
}

type PlaybookStep struct {
	Order   int               `json:"order"`
	Name    string            `json:"name"`
	Action  string            `json:"action"`
	Params  map[string]any    `json:"params"`
	Timeout int               `json:"timeout_seconds"`
}

type SOAROrchestrator struct {
	mu          sync.RWMutex
	incidents   map[string]*Incident
	playbooks   map[string]*Playbook
	httpServer  *http.Server
	startTime   time.Time
}

func NewOrchestrator() *SOAROrchestrator {
	o := &SOAROrchestrator{
		incidents: make(map[string]*Incident),
		playbooks: make(map[string]*Playbook),
		startTime: time.Now(),
	}
	o.loadBuiltinPlaybooks()
	return o
}

func (o *SOAROrchestrator) loadBuiltinPlaybooks() {
	o.playbooks["c2-blocking"] = &Playbook{
		ID: "PB-001", Name: "C2 Communication Blocking", Version: "1.0.0",
		Steps: []PlaybookStep{
			{Order: 1, Name: "Block C2 IP at Firewall", Action: "block_ip", Params: map[string]any{"duration_minutes": 1440}, Timeout: 30},
			{Order: 2, Name: "Kill Malicious Process", Action: "kill_process", Timeout: 15},
			{Order: 3, Name: "Add IOC to Database", Action: "add_ioc", Timeout: 10},
			{Order: 4, Name: "Notify SOC Team", Action: "notify", Timeout: 5},
		},
	}
	o.playbooks["port-scan"] = &Playbook{
		ID: "PB-002", Name: "Port Scan Investigation", Version: "1.0.0",
		Steps: []PlaybookStep{
			{Order: 1, Name: "Gather Scan Details", Action: "investigate", Timeout: 60},
			{Order: 2, Name: "Block Source IP", Action: "block_ip", Params: map[string]any{"duration_minutes": 60}, Timeout: 30},
			{Order: 3, Name: "Notify SOC", Action: "notify", Timeout: 5},
		},
	}
}

func main() {
	o := NewOrchestrator()
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"status": "healthy", "service": "sentinel-soar", "uptime_seconds": int(time.Since(o.startTime).Seconds())})
	})

	mux.HandleFunc("/api/v1/soar/incidents", func(w http.ResponseWriter, r *http.Request) {
		o.mu.RLock()
		defer o.mu.RUnlock()
		incidents := make([]*Incident, 0, len(o.incidents))
		for _, inc := range o.incidents { incidents = append(incidents, inc) }
		json.NewEncoder(w).Encode(incidents)
	})

	mux.HandleFunc("/api/v1/soar/playbooks", func(w http.ResponseWriter, r *http.Request) {
		o.mu.RLock()
		defer o.mu.RUnlock()
		pbs := make([]*Playbook, 0, len(o.playbooks))
		for _, pb := range o.playbooks { pbs = append(pbs, pb) }
		json.NewEncoder(w).Encode(pbs)
	})

	mux.HandleFunc("/api/v1/soar/playbooks/execute", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "Method not allowed", 405); return
		}
		var req struct {
			PlaybookID string `json:"playbook_id"`
			IncidentID string `json:"incident_id"`
			Params     map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", 400); return
		}
		pb, ok := o.playbooks[req.PlaybookID]
		if !ok { http.Error(w, "Playbook not found", 404); return }
		inc := &Incident{
			ID: req.IncidentID, Title: pb.Name, Severity: "high",
			Status: "executing", Playbook: req.PlaybookID, CreatedAt: time.Now(),
		}
		o.mu.Lock()
		o.incidents[inc.ID] = inc
		o.mu.Unlock()
		go o.executePlaybook(pb, inc, req.Params)
		json.NewEncoder(w).Encode(map[string]any{"status": "executing", "incident_id": inc.ID})
	})

	o.httpServer = &http.Server{Addr: ":8200", Handler: mux}
	go func() {
		log.Println("[SOAR] Orchestrator starting on :8200")
		if err := o.httpServer.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("[SOAR] Shutting down...")
	o.httpServer.Shutdown(context.Background())
}

func (o *SOAROrchestrator) executePlaybook(pb *Playbook, inc *Incident, params map[string]any) {
	log.Printf("[SOAR] Executing playbook %s for incident %s (%d steps)", pb.Name, inc.ID, len(pb.Steps))
	for _, step := range pb.Steps {
		log.Printf("[SOAR] Step %d/%d: %s (%s)", step.Order, len(pb.Steps), step.Name, step.Action)
		time.Sleep(500 * time.Millisecond) // Simulate execution
	}
	o.mu.Lock()
	inc.Status = "resolved"
	o.mu.Unlock()
	log.Printf("[SOAR] ✅ Playbook %s completed for incident %s", pb.Name, inc.ID)
}
