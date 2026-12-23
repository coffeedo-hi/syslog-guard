package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"syslog-guard/internal/model"
)

const (
	streamClientBuffer   = 128
	streamKeepaliveEvery = 15 * time.Second
)

// StreamHub fans out live SyslogEvent records to connected SSE clients without
// ever blocking the ingestion pipeline.
type StreamHub struct {
	mu      sync.RWMutex
	clients map[chan []byte]struct{}
}

// NewStreamHub creates an empty StreamHub.
func NewStreamHub() *StreamHub {
	return &StreamHub{
		clients: make(map[chan []byte]struct{}),
	}
}

// OnEvent implements ingest.EventObserver. Slow clients have their oldest queued
// event dropped so ingestion workers never stall.
func (h *StreamHub) OnEvent(ev *model.SyslogEvent) {
	if h == nil || ev == nil {
		return
	}

	h.mu.RLock()
	if len(h.clients) == 0 {
		h.mu.RUnlock()
		return
	}
	data, err := json.Marshal(ev)
	if err != nil {
		h.mu.RUnlock()
		return
	}
	for ch := range h.clients {
		select {
		case ch <- data:
		default:
			// Drop one oldest event to make room for the newest event.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func (h *StreamHub) register() chan []byte {
	ch := make(chan []byte, streamClientBuffer)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *StreamHub) unregister(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "伺服器不支援即時串流")
		return
	}

	// Disable the per-request write deadline for long-lived SSE connections.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch := s.hub.register()
	defer s.hub.unregister(ch)

	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	flusher.Flush()

	ticker := time.NewTicker(streamKeepaliveEvery)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case payload, open := <-ch:
			if !open {
				return
			}
			if _, err := fmt.Fprintf(w, "event: syslog\ndata: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
