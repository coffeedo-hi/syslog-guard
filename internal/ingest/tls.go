package ingest

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"syslog-guard/internal/model"
)

// RFC5425Listener describes an RFC 5425 TLS syslog listener.
type RFC5425Listener interface {
	Start() error
	Addr() string
	Close() error
}

// TLSListener implements RFC 5425 syslog-over-TLS with TLS 1.2 as the minimum protocol version.
// It reuses handleStreamConn via streamAcceptor for RFC 6587 octet-counting and newline framing.
type TLSListener struct {
	addr           string
	certFile       string
	keyFile        string
	maxPacketBytes int
	idleTimeout    time.Duration
	enqueue        func(model.RawPacket) bool

	mu       sync.Mutex
	acceptor *streamAcceptor
}

var _ RFC5425Listener = (*TLSListener)(nil)

// NewTLSListener constructs an RFC 5425 TLSListener.
func NewTLSListener(addr, certFile, keyFile string, maxPacketBytes int, idleTimeout time.Duration, enqueue func(model.RawPacket) bool) *TLSListener {
	if maxPacketBytes <= 0 {
		maxPacketBytes = defaultMaxPacketBytes
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeoutSec * time.Second
	}
	return &TLSListener{
		addr:           addr,
		certFile:       certFile,
		keyFile:        keyFile,
		maxPacketBytes: maxPacketBytes,
		idleTimeout:    idleTimeout,
		enqueue:        enqueue,
	}
}

// Start loads the TLS certificate/key, enforces TLS 1.2+, and begins accepting connections.
func (l *TLSListener) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.acceptor != nil {
		return errors.New("tls listener already started")
	}

	if strings.TrimSpace(l.certFile) == "" || strings.TrimSpace(l.keyFile) == "" {
		return errors.New("tls listener: cert file and key file are required")
	}

	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		return fmt.Errorf("tls listener: load key pair (%q, %q): %w", l.certFile, l.keyFile, err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := tls.Listen("tcp", l.addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("tls listener: listen %q: %w", l.addr, err)
	}

	l.acceptor = newStreamAcceptor(ln, "tls", l.maxPacketBytes, l.idleTimeout, l.enqueue)
	l.acceptor.start()
	slog.Info("tls listener started", "addr", l.acceptor.addr(), "min_tls", "1.2", "max_packet_bytes", l.maxPacketBytes, "idle_timeout", l.idleTimeout)
	return nil
}

// Addr returns the bound listener address, or the configured address before Start.
func (l *TLSListener) Addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.acceptor != nil {
		return l.acceptor.addr()
	}
	return l.addr
}

// Close stops accepting TLS connections, closes active connections, and waits for handlers to finish.
func (l *TLSListener) Close() error {
	l.mu.Lock()
	acc := l.acceptor
	l.acceptor = nil
	l.mu.Unlock()

	if acc == nil {
		return nil
	}
	return acc.close()
}
