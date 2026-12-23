package ingest

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"syslog-guard/internal/model"
)

const udpSocketReadBufferBytes = 4 * 1024 * 1024

// UDPListener receives RFC 3164/5424 syslog datagrams over UDP and enqueues copied payloads.
type UDPListener struct {
	addr           string
	maxPacketBytes int
	enqueue        func(model.RawPacket) bool

	mu        sync.Mutex
	conn      *net.UDPConn
	boundAddr string
	closed    atomic.Bool
	wg        sync.WaitGroup
}

// NewUDPListener constructs a UDPListener bound to addr when Start is called.
func NewUDPListener(addr string, maxPacketBytes int, enqueue func(model.RawPacket) bool) *UDPListener {
	if maxPacketBytes <= 0 {
		maxPacketBytes = defaultMaxPacketBytes
	}
	return &UDPListener{
		addr:           addr,
		maxPacketBytes: maxPacketBytes,
		enqueue:        enqueue,
	}
}

// Start binds the UDP socket and starts the packet read loop.
func (l *UDPListener) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.conn != nil {
		return errors.New("udp listener already started")
	}

	pc, err := net.ListenPacket("udp", l.addr)
	if err != nil {
		return fmt.Errorf("udp listener: listen %q: %w", l.addr, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return fmt.Errorf("udp listener: unexpected packet conn type %T", pc)
	}
	// Best-effort kernel receive buffer expansion for burst absorption.
	_ = udpConn.SetReadBuffer(udpSocketReadBufferBytes)

	l.conn = udpConn
	l.boundAddr = udpConn.LocalAddr().String()
	l.closed.Store(false)

	l.wg.Add(1)
	go l.readLoop(udpConn)

	slog.Info("udp listener started", "addr", l.boundAddr, "max_packet_bytes", l.maxPacketBytes)
	return nil
}

// Addr returns the bound listener address, or the configured address before Start.
func (l *UDPListener) Addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.boundAddr != "" {
		return l.boundAddr
	}
	return l.addr
}

// Close stops accepting UDP packets and waits for the read loop to exit.
func (l *UDPListener) Close() error {
	l.mu.Lock()
	if l.closed.Swap(true) {
		l.mu.Unlock()
		l.wg.Wait()
		return nil
	}
	conn := l.conn
	l.conn = nil
	l.mu.Unlock()

	var closeErr error
	if conn != nil {
		closeErr = conn.Close()
	}
	l.wg.Wait()
	return closeErr
}

func (l *UDPListener) readLoop(conn *net.UDPConn) {
	defer l.wg.Done()

	buf := make([]byte, l.maxPacketBytes)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// On Windows, ICMP Port Unreachable or transient errors can surface on UDP sockets.
			slog.Debug("udp read error", "err", err)
			continue
		}
		if n == 0 {
			continue
		}

		// Copy payload before enqueueing so the read buffer can be reused safely.
		payload := make([]byte, n)
		copy(payload, buf[:n])

		sourceIP := ""
		if remoteAddr != nil && remoteAddr.IP != nil {
			sourceIP = remoteAddr.IP.String()
		}

		if l.enqueue != nil {
			l.enqueue(model.RawPacket{
				ReceivedAt: time.Now().UTC(),
				SourceIP:   sourceIP,
				Protocol:   "udp",
				Payload:    payload,
			})
		}
	}
}
