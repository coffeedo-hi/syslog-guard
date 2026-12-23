package ingest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"syslog-guard/internal/model"
)

const (
	streamBufSize       = 16 * 1024
	maxOctetLenDigits   = 10
	maxDiscardOctetSize = 16 * 1024 * 1024 // 16 MiB safety cap to prevent slowloris discard hangs
	discardChunkSize    = 32 * 1024
)

// TCPListener receives syslog messages over TCP using RFC 6587 octet-counting or newline framing.
type TCPListener struct {
	addr           string
	maxPacketBytes int
	idleTimeout    time.Duration
	enqueue        func(model.RawPacket) bool

	mu       sync.Mutex
	acceptor *streamAcceptor
}

// NewTCPListener constructs a TCPListener bound to addr when Start is called.
func NewTCPListener(addr string, maxPacketBytes int, idleTimeout time.Duration, enqueue func(model.RawPacket) bool) *TCPListener {
	if maxPacketBytes <= 0 {
		maxPacketBytes = defaultMaxPacketBytes
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeoutSec * time.Second
	}
	return &TCPListener{
		addr:           addr,
		maxPacketBytes: maxPacketBytes,
		idleTimeout:    idleTimeout,
		enqueue:        enqueue,
	}
}

// Start binds the TCP port and starts accepting connections.
func (l *TCPListener) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.acceptor != nil {
		return errors.New("tcp listener already started")
	}

	ln, err := net.Listen("tcp", l.addr)
	if err != nil {
		return fmt.Errorf("tcp listener: listen %q: %w", l.addr, err)
	}

	l.acceptor = newStreamAcceptor(ln, "tcp", l.maxPacketBytes, l.idleTimeout, l.enqueue)
	l.acceptor.start()
	slog.Info("tcp listener started", "addr", l.acceptor.addr(), "max_packet_bytes", l.maxPacketBytes, "idle_timeout", l.idleTimeout)
	return nil
}

// Addr returns the bound listener address, or the configured address before Start.
func (l *TCPListener) Addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.acceptor != nil {
		return l.acceptor.addr()
	}
	return l.addr
}

// Close stops accepting new connections, closes active connections, and waits for handlers to finish.
func (l *TCPListener) Close() error {
	l.mu.Lock()
	acc := l.acceptor
	l.acceptor = nil
	l.mu.Unlock()

	if acc == nil {
		return nil
	}
	return acc.close()
}

// streamAcceptor is shared between TCPListener and TLSListener for accept, tracking, and graceful shutdown.
type streamAcceptor struct {
	ln             net.Listener
	protocol       string
	maxPacketBytes int
	idleTimeout    time.Duration
	enqueue        func(model.RawPacket) bool
	boundAddr      string

	stopCh chan struct{}
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func newStreamAcceptor(ln net.Listener, protocol string, maxPacketBytes int, idleTimeout time.Duration, enqueue func(model.RawPacket) bool) *streamAcceptor {
	return &streamAcceptor{
		ln:             ln,
		protocol:       protocol,
		maxPacketBytes: maxPacketBytes,
		idleTimeout:    idleTimeout,
		enqueue:        enqueue,
		boundAddr:      ln.Addr().String(),
		stopCh:         make(chan struct{}),
		conns:          make(map[net.Conn]struct{}),
	}
}

func (a *streamAcceptor) addr() string {
	return a.boundAddr
}

func (a *streamAcceptor) start() {
	a.wg.Add(1)
	go a.acceptLoop()
}

func (a *streamAcceptor) acceptLoop() {
	defer a.wg.Done()

	for {
		conn, err := a.ln.Accept()
		if err != nil {
			if a.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Debug("stream accept error", "protocol", a.protocol, "err", err)
			continue
		}

		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			_ = conn.Close()
			return
		}
		a.conns[conn] = struct{}{}
		a.wg.Add(1)
		a.mu.Unlock()

		go func(c net.Conn) {
			defer a.wg.Done()
			defer func() {
				a.mu.Lock()
				delete(a.conns, c)
				a.mu.Unlock()
			}()

			var emit func(model.RawPacket)
			if a.enqueue != nil {
				emit = func(pkt model.RawPacket) {
					a.enqueue(pkt)
				}
			}
			handleStreamConn(c, a.protocol, a.maxPacketBytes, a.idleTimeout, emit, a.stopCh)
		}(conn)
	}
}

func (a *streamAcceptor) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

func (a *streamAcceptor) close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		a.wg.Wait()
		return nil
	}
	a.closed = true
	close(a.stopCh)
	conns := make([]net.Conn, 0, len(a.conns))
	for c := range a.conns {
		conns = append(conns, c)
	}
	a.mu.Unlock()

	lnErr := a.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	a.wg.Wait()
	return lnErr
}

// handleStreamConn reads syslog messages from a stream connection (TCP or TLS).
// It supports both RFC 6587 octet-counting ("<len> <msg>") and newline-delimited ("\n" / "\r\n") framing,
// caps each message at maxPacketBytes without OOM, and enforces per-read idleTimeout.
func handleStreamConn(conn net.Conn, protocol string, maxPacketBytes int, idleTimeout time.Duration, enqueue func(model.RawPacket), stopCh <-chan struct{}) {
	defer func() { _ = conn.Close() }()

	if maxPacketBytes <= 0 {
		maxPacketBytes = defaultMaxPacketBytes
	}

	if stopCh != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-stopCh:
				_ = conn.Close()
			case <-done:
			}
		}()
	}

	sourceIP := extractSourceIP(conn.RemoteAddr())
	bufSize := streamBufSize
	if maxPacketBytes < bufSize {
		bufSize = maxPacketBytes
	}
	if bufSize < 256 {
		bufSize = 256
	}
	br := bufio.NewReaderSize(&idleDeadlineReader{conn: conn, timeout: idleTimeout}, bufSize)

	emit := func(payload []byte) {
		if len(payload) == 0 || enqueue == nil {
			return
		}
		enqueue(model.RawPacket{
			ReceivedAt: time.Now().UTC(),
			SourceIP:   sourceIP,
			Protocol:   protocol,
			Payload:    payload,
		})
	}

	var prefix []byte
	for {
		if stopCh != nil {
			select {
			case <-stopCh:
				return
			default:
			}
		}

		b, err := br.ReadByte()
		if err != nil {
			return
		}

		// RFC 6587 octet-counting starts with NONZERO-DIGIT *(DIGIT) SP.
		if b >= '1' && b <= '9' {
			prefix = prefix[:0]
			prefix = append(prefix, b)

			var (
				isOctetCount bool
				delim        byte
				readErr      error
			)
			for len(prefix) <= maxOctetLenDigits {
				nb, err := br.ReadByte()
				if err != nil {
					readErr = err
					break
				}
				if nb >= '0' && nb <= '9' {
					prefix = append(prefix, nb)
					continue
				}
				if nb == ' ' {
					isOctetCount = true
				} else {
					delim = nb
				}
				break
			}

			if readErr != nil {
				// EOF immediately after digits: emit partial line if any.
				if errors.Is(readErr, io.EOF) && len(prefix) > 0 {
					out := make([]byte, len(prefix))
					copy(out, prefix)
					emit(bytes.TrimRight(out, "\r"))
				}
				return
			}

			if isOctetCount {
				msgLen, parseErr := strconv.ParseInt(string(prefix), 10, 64)
				if parseErr == nil && msgLen > 0 {
					if !readOctetFrame(br, msgLen, maxPacketBytes, sourceIP, protocol, emit) {
						return
					}
					continue
				}
			}

			// Not an octet-counted frame: fall back to newline-delimited framing preserving prefix.
			if delim == '\n' {
				trimmed := bytes.TrimRight(prefix, "\r")
				if len(trimmed) > 0 {
					if len(trimmed) > maxPacketBytes {
						trimmed = trimmed[:maxPacketBytes]
					}
					out := make([]byte, len(trimmed))
					copy(out, trimmed)
					emit(out)
				}
				continue
			}

			initial := make([]byte, len(prefix), len(prefix)+1)
			copy(initial, prefix)
			if delim != 0 {
				initial = append(initial, delim)
			}
			if !readLineFrame(br, initial, maxPacketBytes, sourceIP, protocol, emit) {
				return
			}
			continue
		}

		// Plain empty newline line.
		if b == '\n' {
			continue
		}

		if !readLineFrame(br, []byte{b}, maxPacketBytes, sourceIP, protocol, emit) {
			return
		}
	}
}

func readOctetFrame(br *bufio.Reader, msgLen int64, maxPacketBytes int, sourceIP, protocol string, emit func([]byte)) bool {
	if msgLen > maxDiscardOctetSize {
		slog.Warn("stream octet frame exceeds hard discard limit; closing connection",
			"protocol", protocol, "source_ip", sourceIP, "frame_len", msgLen)
		return false
	}

	readLen := msgLen
	var discardLen int64
	if msgLen > int64(maxPacketBytes) {
		readLen = int64(maxPacketBytes)
		discardLen = msgLen - readLen
		slog.Warn("stream octet frame truncated",
			"protocol", protocol, "source_ip", sourceIP, "frame_len", msgLen, "max_bytes", maxPacketBytes)
	}

	payload := make([]byte, readLen)
	if _, err := io.ReadFull(br, payload); err != nil {
		return false
	}

	if discardLen > 0 {
		if err := discardExact(br, discardLen); err != nil {
			return false
		}
	}

	emit(payload)
	return true
}

func readLineFrame(br *bufio.Reader, initial []byte, maxPacketBytes int, sourceIP, protocol string, emit func([]byte)) bool {
	buf := make([]byte, 0, minInt(len(initial)+256, maxPacketBytes))
	if len(initial) > maxPacketBytes {
		buf = append(buf, initial[:maxPacketBytes]...)
	} else {
		buf = append(buf, initial...)
	}
	truncated := len(initial) > maxPacketBytes

	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			chunk := frag
			if err == nil && chunk[len(chunk)-1] == '\n' {
				chunk = chunk[:len(chunk)-1]
			}
			remaining := maxPacketBytes - len(buf)
			if remaining > 0 {
				if len(chunk) > remaining {
					buf = append(buf, chunk[:remaining]...)
					truncated = true
				} else {
					buf = append(buf, chunk...)
				}
			} else if len(chunk) > 0 {
				truncated = true
			}
		}

		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if truncated {
				slog.Warn("stream line frame truncated",
					"protocol", protocol, "source_ip", sourceIP, "max_bytes", maxPacketBytes)
			}
			trimmed := bytes.TrimRight(buf, "\r")
			if len(trimmed) > 0 {
				emit(trimmed)
			}
			return false
		}
		return false
	}

	if truncated {
		slog.Warn("stream line frame truncated",
			"protocol", protocol, "source_ip", sourceIP, "max_bytes", maxPacketBytes)
	}
	trimmed := bytes.TrimRight(buf, "\r")
	if len(trimmed) > 0 {
		emit(trimmed)
	}
	return true
}

func discardExact(r io.Reader, n int64) error {
	var scratch [discardChunkSize]byte
	for n > 0 {
		toRead := int64(len(scratch))
		if n < toRead {
			toRead = n
		}
		nr, err := r.Read(scratch[:toRead])
		n -= int64(nr)
		if err != nil {
			if n == 0 && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	return nil
}

// idleDeadlineReader refreshes the connection read deadline before each underlying Read.
type idleDeadlineReader struct {
	conn    net.Conn
	timeout time.Duration
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	if r.timeout > 0 {
		_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return r.conn.Read(p)
}

func extractSourceIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
