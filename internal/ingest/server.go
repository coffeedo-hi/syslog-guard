package ingest

import (
	"context"
	"errors"
	"sync"
	"time"

	"syslog-guard/internal/config"
)

// Server coordinates the ingestion Pipeline alongside UDP, TCP, and optional TLS listeners.
type Server struct {
	cfg      config.IngestConfig
	pipeline *Pipeline
	udp      *UDPListener
	tcp      *TCPListener
	tls      *TLSListener

	mu      sync.Mutex
	started bool
}

// NewServer creates a Server configured from cfg. Call Start to begin listening.
func NewServer(cfg config.IngestConfig, parser ParserFunc, writer BatchWriter, droppedSink DroppedSink, observers ...EventObserver) *Server {
	p := NewPipeline(cfg, parser, writer, droppedSink, observers...)
	idleTimeout := time.Duration(cfg.TCPIdleTimeoutSec) * time.Second
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeoutSec * time.Second
	}

	s := &Server{
		cfg:      cfg,
		pipeline: p,
	}
	if cfg.EnableUDP {
		s.udp = NewUDPListener(cfg.UDPAddr, cfg.MaxPacketBytes, p.Enqueue)
	}
	if cfg.EnableTCP {
		s.tcp = NewTCPListener(cfg.TCPAddr, cfg.MaxPacketBytes, idleTimeout, p.Enqueue)
	}
	if cfg.EnableTLS {
		s.tls = NewTLSListener(cfg.TLSAddr, cfg.TLSCertFile, cfg.TLSKeyFile, cfg.MaxPacketBytes, idleTimeout, p.Enqueue)
	}
	return s
}

// Start launches the pipeline and all enabled listeners.
// If a listener fails to start, any previously started listeners and the pipeline are cleanly stopped.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("ingest server already started")
	}

	s.pipeline.Start()

	var closers []func() error
	rollback := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			_ = closers[i]()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.pipeline.Shutdown(ctx)
	}

	if s.udp != nil {
		if err := s.udp.Start(); err != nil {
			rollback()
			return err
		}
		closers = append(closers, s.udp.Close)
	}

	if s.tcp != nil {
		if err := s.tcp.Start(); err != nil {
			rollback()
			return err
		}
		closers = append(closers, s.tcp.Close)
	}

	if s.tls != nil {
		if err := s.tls.Start(); err != nil {
			rollback()
			return err
		}
		closers = append(closers, s.tls.Close)
	}

	s.started = true
	return nil
}

// Shutdown closes all listeners first so no new packets enter, then drains and flushes the pipeline.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	udp := s.udp
	tcp := s.tcp
	tlsL := s.tls
	s.mu.Unlock()

	var errs []error
	if udp != nil {
		if err := udp.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if tcp != nil {
		if err := tcp.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if tlsL != nil {
		if err := tlsL.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.pipeline.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Stats returns a snapshot of the underlying pipeline statistics.
func (s *Server) Stats() PipelineStats {
	return s.pipeline.Stats()
}

// UDPAddr returns the bound UDP address, or empty if UDP is disabled.
func (s *Server) UDPAddr() string {
	if s.udp == nil {
		return ""
	}
	return s.udp.Addr()
}

// TCPAddr returns the bound TCP address, or empty if TCP is disabled.
func (s *Server) TCPAddr() string {
	if s.tcp == nil {
		return ""
	}
	return s.tcp.Addr()
}

// TLSAddr returns the bound TLS address, or empty if TLS is disabled.
func (s *Server) TLSAddr() string {
	if s.tls == nil {
		return ""
	}
	return s.tls.Addr()
}

// Pipeline returns the underlying ingestion Pipeline.
func (s *Server) Pipeline() *Pipeline {
	return s.pipeline
}
