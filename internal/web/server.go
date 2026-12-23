package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/storage"
)

//go:embed assets/*
var embeddedAssets embed.FS

const (
	maxRequestBodyBytes = 1 << 20 // 1 MiB
	cspPolicy           = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
)

// Server serves the embedded SyslogGuard web console and JSON/SSE APIs.
type Server struct {
	mu         sync.RWMutex
	cfg        *config.Config
	store      *storage.Store
	pipeline   PipelineStatsProvider
	alerts     AlertService
	archives   ArchiveService
	hub        *StreamHub
	handler    http.Handler
	httpServer *http.Server
	listener   net.Listener
}

// NewServer constructs a web Server ready to be mounted via Handler() or started via Start().
func NewServer(cfg *config.Config, store *storage.Store, pipeline PipelineStatsProvider, alerts AlertService, archives ArchiveService) *Server {
	s := &Server{
		cfg:      cfg,
		store:    store,
		pipeline: pipeline,
		alerts:   alerts,
		archives: archives,
		hub:      NewStreamHub(),
	}
	s.handler = s.buildHandler()
	return s
}

// Handler returns the root HTTP handler with security headers and optional authentication middleware.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// StreamHub returns the live event StreamHub implementing ingest.EventObserver.
func (s *Server) StreamHub() *StreamHub {
	return s.hub
}

// Start binds the configured TCP address synchronously and starts serving HTTP in a background goroutine.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Server.ListenAddr)
	if err != nil {
		return fmt.Errorf("web: listen %q: %w", s.cfg.Server.ListenAddr, err)
	}

	readTimeout := time.Duration(s.cfg.Server.ReadTimeoutSec) * time.Second
	if readTimeout <= 0 {
		readTimeout = 15 * time.Second
	}
	writeTimeout := time.Duration(s.cfg.Server.WriteTimeoutSec) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}

	srv := &http.Server{
		Handler:      s.handler,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  60 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpServer = srv
	s.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Serve exits normally on Shutdown.
		}
	}()
	return nil
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.RLock()
	srv := s.httpServer
	s.mu.RUnlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints (always accessible).
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)

	// Dashboard, events, CSV export, and SSE stream.
	mux.HandleFunc("GET /api/dashboard", s.handleDashboard)
	mux.HandleFunc("GET /api/events", s.handleListEvents)
	mux.HandleFunc("GET /api/events/export.csv", s.handleExportEventsCSV)
	mux.HandleFunc("GET /api/events/{id}", s.handleGetEvent)
	mux.HandleFunc("GET /api/stream", s.handleStream)

	// Devices.
	mux.HandleFunc("GET /api/devices", s.handleListDevices)
	mux.HandleFunc("PUT /api/devices/{ip}", s.handleUpdateDevice)

	// Alerts.
	mux.HandleFunc("GET /api/alerts/rules", s.handleListAlertRules)
	mux.HandleFunc("POST /api/alerts/rules", s.handleCreateAlertRule)
	mux.HandleFunc("PUT /api/alerts/rules/{id}", s.handleUpdateAlertRule)
	mux.HandleFunc("DELETE /api/alerts/rules/{id}", s.handleDeleteAlertRule)
	mux.HandleFunc("GET /api/alerts/history", s.handleListAlertHistory)
	mux.HandleFunc("POST /api/alerts/test", s.handleTestAlert)

	// Archives.
	mux.HandleFunc("GET /api/archives", s.handleListArchives)
	mux.HandleFunc("POST /api/archives/run", s.handleRunArchive)
	mux.HandleFunc("POST /api/archives/{id}/verify", s.handleVerifyArchive)
	mux.HandleFunc("GET /api/archives/{id}/download", s.handleDownloadArchive)

	// Settings.
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleUpdateSettings)

	// Static embedded assets.
	assetsFS, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		panic("web: embed assets sub-fs: " + err.Error())
	}
	fileServer := http.FileServer(http.FS(assetsFS))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "找不到指定的 API 路徑")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(assetsFS, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	return securityHeadersMiddleware(s.authMiddleware(mux))
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", cspPolicy)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, messageZH string) {
	writeJSON(w, status, map[string]string{"error": messageZH})
}

func decodeJSON(r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxRequestBodyBytes))
	return dec.Decode(dst)
}
