package ingest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
)

type mockWriter struct {
	mu       sync.Mutex
	events   []*model.SyslogEvent
	delay    time.Duration
	batches  int
	writeErr error
}

func (w *mockWriter) InsertBatch(ctx context.Context, events []*model.SyslogEvent) error {
	if w.delay > 0 {
		select {
		case <-time.After(w.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.writeErr != nil {
		return w.writeErr
	}
	w.batches++
	w.events = append(w.events, events...)
	return nil
}

func (w *mockWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.events)
}

func (w *mockWriter) snapshot() []*model.SyslogEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*model.SyslogEvent, len(w.events))
	copy(out, w.events)
	return out
}

type mockDroppedSink struct {
	total atomic.Int64
	calls atomic.Int64
}

func (d *mockDroppedSink) AddDropped(_ context.Context, delta int64) error {
	d.total.Add(delta)
	d.calls.Add(1)
	return nil
}

type mockObserver struct {
	mu     sync.Mutex
	events []*model.SyslogEvent
}

func (o *mockObserver) OnEvent(ev *model.SyslogEvent) {
	o.mu.Lock()
	o.events = append(o.events, ev)
	o.mu.Unlock()
}

func (o *mockObserver) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.events)
}

func testParser(pkt model.RawPacket) *model.SyslogEvent {
	return &model.SyslogEvent{
		ReceivedAt:  model.FormatUTC(pkt.ReceivedAt),
		EventTime:   model.FormatUTC(pkt.ReceivedAt),
		SourceIP:    pkt.SourceIP,
		RawMessage:  string(pkt.Payload),
		LogType:     pkt.Protocol,
		SummaryZH:   "測試事件",
		RiskLevelZH: model.RiskNormal,
		CategoryZH:  model.CatOther,
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func generateSelfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "127.0.0.1",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	dir := t.TempDir()
	certFile = filepath.Join(dir, "server.crt")
	keyFile = filepath.Join(dir, "server.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func TestUDPIngestion(t *testing.T) {
	writer := &mockWriter{}
	dropped := &mockDroppedSink{}
	obs := &mockObserver{}

	cfg := config.IngestConfig{
		UDPAddr:           "127.0.0.1:0",
		EnableUDP:         true,
		EnableTCP:         false,
		EnableTLS:         false,
		MaxPacketBytes:    65536,
		TCPIdleTimeoutSec: 5,
		QueueCapacity:     128,
		Workers:           2,
		BatchSize:         10,
		BatchFlushMS:      50,
	}

	srv := NewServer(cfg, testParser, writer, dropped, obs)
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	}()

	conn, err := net.Dial("udp", srv.UDPAddr())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()

	const total = 5
	for i := 0; i < total; i++ {
		msg := fmt.Sprintf("<134>1 2026-12-23T02:00:00Z fw01 test - - - udp-msg-%d", i)
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write udp %d: %v", i, err)
		}
	}

	waitUntil(t, 3*time.Second, func() bool {
		return writer.count() == total && obs.count() == total
	}, "all UDP events flushed and observed")

	stats := srv.Stats()
	if stats.ReceivedCount != total || stats.WrittenCount != total || stats.DroppedCount != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	seen := make(map[string]bool)
	for _, ev := range writer.snapshot() {
		if ev.LogType != "udp" {
			t.Fatalf("expected protocol udp, got %q", ev.LogType)
		}
		if ev.SourceIP != "127.0.0.1" {
			t.Fatalf("expected source_ip 127.0.0.1, got %q", ev.SourceIP)
		}
		seen[ev.RawMessage] = true
	}
	for i := 0; i < total; i++ {
		want := fmt.Sprintf("<134>1 2026-12-23T02:00:00Z fw01 test - - - udp-msg-%d", i)
		if !seen[want] {
			t.Fatalf("missing UDP message %q (possible buffer reuse corruption)", want)
		}
	}
}

func TestTCPFramingNewlineAndOctetCounting(t *testing.T) {
	writer := &mockWriter{}
	dropped := &mockDroppedSink{}

	cfg := config.IngestConfig{
		TCPAddr:           "127.0.0.1:0",
		EnableUDP:         false,
		EnableTCP:         true,
		EnableTLS:         false,
		MaxPacketBytes:    65536,
		TCPIdleTimeoutSec: 5,
		QueueCapacity:     128,
		Workers:           2,
		BatchSize:         10,
		BatchFlushMS:      50,
	}

	srv := NewServer(cfg, testParser, writer, dropped)
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	}()

	conn, err := net.Dial("tcp", srv.TCPAddr())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer conn.Close()

	nlMsg1 := "<134>newline-msg-1"
	nlMsg2 := "<134>crlf-msg-2"
	octetMsg1 := "<165>1 2026-12-23T02:00:00Z host app - - - octet-msg-with-newline\ninside"
	octetMsg2 := "<165>second-octet"
	digitLine := "2026-12-23T02:00:00Z non-octet-line"

	var payload bytes.Buffer
	payload.WriteString(nlMsg1 + "\n")
	payload.WriteString(nlMsg2 + "\r\n")
	payload.WriteString("\n") // empty line should be ignored
	fmt.Fprintf(&payload, "%d %s", len(octetMsg1), octetMsg1)
	fmt.Fprintf(&payload, "%d %s", len(octetMsg2), octetMsg2)
	payload.WriteString(digitLine + "\n")

	if _, err := conn.Write(payload.Bytes()); err != nil {
		t.Fatalf("write tcp: %v", err)
	}

	want := map[string]bool{
		nlMsg1:    false,
		nlMsg2:    false,
		octetMsg1: false,
		octetMsg2: false,
		digitLine: false,
	}

	waitUntil(t, 3*time.Second, func() bool {
		return writer.count() == len(want)
	}, "all TCP framed messages received")

	for _, ev := range writer.snapshot() {
		if _, ok := want[ev.RawMessage]; !ok {
			t.Fatalf("unexpected TCP message: %q", ev.RawMessage)
		}
		want[ev.RawMessage] = true
		if ev.LogType != "tcp" {
			t.Fatalf("expected protocol tcp, got %q", ev.LogType)
		}
	}
	for msg, found := range want {
		if !found {
			t.Fatalf("missing expected TCP message: %q", msg)
		}
	}
}

func TestTCPOversizedMessageDoesNotHangOrOOM(t *testing.T) {
	const maxBytes = 65536
	writer := &mockWriter{}
	dropped := &mockDroppedSink{}

	cfg := config.IngestConfig{
		TCPAddr:           "127.0.0.1:0",
		EnableUDP:         false,
		EnableTCP:         true,
		EnableTLS:         false,
		MaxPacketBytes:    maxBytes,
		TCPIdleTimeoutSec: 5,
		QueueCapacity:     64,
		Workers:           2,
		BatchSize:         10,
		BatchFlushMS:      50,
	}

	srv := NewServer(cfg, testParser, writer, dropped)
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	conn, err := net.Dial("tcp", srv.TCPAddr())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer conn.Close()

	// 1. Oversized newline-delimited message (100KB) followed by a normal message.
	bigLine := "<134>" + strings.Repeat("A", 100*1024) + "\n"
	afterLine := "<134>healthy-after-big-line\n"
	if _, err := conn.Write([]byte(bigLine + afterLine)); err != nil {
		t.Fatalf("write oversized line: %v", err)
	}

	// 2. Oversized RFC 6587 octet-counted message (96KB) followed by a normal octet-counted message.
	bigOctetBody := "<165>" + strings.Repeat("B", 96*1024)
	afterOctetBody := "<165>healthy-after-big-octet"
	var octetBuf bytes.Buffer
	fmt.Fprintf(&octetBuf, "%d %s", len(bigOctetBody), bigOctetBody)
	fmt.Fprintf(&octetBuf, "%d %s", len(afterOctetBody), afterOctetBody)
	if _, err := conn.Write(octetBuf.Bytes()); err != nil {
		t.Fatalf("write oversized octet: %v", err)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return writer.count() == 4
	}, "all oversized (truncated) and subsequent healthy messages processed")

	var foundAfterLine, foundAfterOctet bool
	for _, ev := range writer.snapshot() {
		if len(ev.RawMessage) > maxBytes {
			t.Fatalf("event exceeded maxPacketBytes (%d): got %d", maxBytes, len(ev.RawMessage))
		}
		switch ev.RawMessage {
		case "<134>healthy-after-big-line":
			foundAfterLine = true
		case "<165>healthy-after-big-octet":
			foundAfterOctet = true
		}
	}
	if !foundAfterLine || !foundAfterOctet {
		t.Fatalf("listener failed to recover after oversized frames: line=%v octet=%v", foundAfterLine, foundAfterOctet)
	}
}

func TestLogStormBackpressureAndDroppedSink(t *testing.T) {
	writer := &mockWriter{delay: 150 * time.Millisecond}
	dropped := &mockDroppedSink{}

	cfg := config.IngestConfig{
		QueueCapacity: 10,
		Workers:       1,
		BatchSize:     5,
		BatchFlushMS:  50,
	}

	p := NewPipeline(cfg, testParser, writer, dropped)
	p.Start()

	const sent = 200
	var accepted, rejected int64
	for i := 0; i < sent; i++ {
		ok := p.Enqueue(model.RawPacket{
			ReceivedAt: time.Now().UTC(),
			SourceIP:   "10.0.0.1",
			Protocol:   "udp",
			Payload:    []byte(fmt.Sprintf("storm-%d", i)),
		})
		if ok {
			accepted++
		} else {
			rejected++
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	stats := p.Stats()
	if stats.DroppedCount == 0 || rejected == 0 {
		t.Fatalf("expected dropped packets under log storm, stats=%+v rejected=%d", stats, rejected)
	}
	if stats.DroppedCount != rejected {
		t.Fatalf("dropped count mismatch: stats=%d rejected=%d", stats.DroppedCount, rejected)
	}
	if dropped.total.Load() != stats.DroppedCount {
		t.Fatalf("droppedSink mismatch: sink=%d stats=%d", dropped.total.Load(), stats.DroppedCount)
	}
	if stats.ReceivedCount != sent {
		t.Fatalf("received count mismatch: got=%d want=%d", stats.ReceivedCount, sent)
	}
	if stats.WrittenCount != accepted {
		t.Fatalf("written count mismatch: got=%d want=%d", stats.WrittenCount, accepted)
	}
}

func TestGracefulShutdownFlushesAllAcceptedEvents(t *testing.T) {
	writer := &mockWriter{}
	dropped := &mockDroppedSink{}

	cfg := config.IngestConfig{
		QueueCapacity: 500,
		Workers:       4,
		BatchSize:     1000, // intentionally larger than burst so shutdown must flush
		BatchFlushMS:  60000,
	}

	p := NewPipeline(cfg, testParser, writer, dropped)
	p.Start()

	const total = 150
	for i := 0; i < total; i++ {
		if !p.Enqueue(model.RawPacket{
			ReceivedAt: time.Now().UTC(),
			SourceIP:   "10.0.0.2",
			Protocol:   "udp",
			Payload:    []byte(fmt.Sprintf("shutdown-%d", i)),
		}) {
			t.Fatalf("unexpected drop at event %d", i)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	if got := writer.count(); got != total {
		t.Fatalf("graceful shutdown lost events: got=%d want=%d", got, total)
	}
	if got := p.Stats().WrittenCount; got != total {
		t.Fatalf("written count mismatch: got=%d want=%d", got, total)
	}
	// Enqueue after shutdown must fail cleanly without panicking.
	if p.Enqueue(model.RawPacket{Payload: []byte("late")}) {
		t.Fatalf("expected enqueue after shutdown to return false")
	}
}

func TestTLSListenerValidationAndSelfSignedIngestion(t *testing.T) {
	// Case 1: EnableTLS with missing cert/key fails cleanly and rolls back earlier listeners.
	badCfg := config.IngestConfig{
		UDPAddr:           "127.0.0.1:0",
		TCPAddr:           "127.0.0.1:0",
		TLSAddr:           "127.0.0.1:0",
		EnableUDP:         true,
		EnableTCP:         true,
		EnableTLS:         true,
		TLSCertFile:       "",
		TLSKeyFile:        "",
		MaxPacketBytes:    65536,
		TCPIdleTimeoutSec: 5,
		QueueCapacity:     32,
		Workers:           1,
		BatchSize:         10,
		BatchFlushMS:      50,
	}
	badSrv := NewServer(badCfg, testParser, &mockWriter{}, &mockDroppedSink{})
	if err := badSrv.Start(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = badSrv.Shutdown(ctx)
		t.Fatalf("expected error when EnableTLS=true without cert/key")
	}

	// Case 2: Valid self-signed cert accepts TLS 1.2+ and rejects TLS 1.1.
	certFile, keyFile := generateSelfSignedCert(t)
	writer := &mockWriter{}
	dropped := &mockDroppedSink{}

	cfg := config.IngestConfig{
		TLSAddr:           "127.0.0.1:0",
		EnableUDP:         false,
		EnableTCP:         false,
		EnableTLS:         true,
		TLSCertFile:       certFile,
		TLSKeyFile:        keyFile,
		MaxPacketBytes:    65536,
		TCPIdleTimeoutSec: 5,
		QueueCapacity:     64,
		Workers:           2,
		BatchSize:         10,
		BatchFlushMS:      50,
	}

	srv := NewServer(cfg, testParser, writer, dropped)
	if err := srv.Start(); err != nil {
		t.Fatalf("tls server start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("tls server shutdown: %v", err)
		}
	}()

	// Verify TLS 1.1 is rejected.
	oldConn, err := tls.Dial("tcp", srv.TLSAddr(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // unit test with ephemeral self-signed cert
		MaxVersion:         tls.VersionTLS11,
	})
	if err == nil {
		_ = oldConn.Close()
		t.Fatalf("expected TLS 1.1 handshake to be rejected")
	}

	// Verify TLS 1.2+ works for both newline and octet-counted syslog frames.
	conn, err := tls.Dial("tcp", srv.TLSAddr(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // unit test with ephemeral self-signed cert
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls 1.2 dial: %v", err)
	}
	defer conn.Close()

	nlMsg := "<134>tls-newline-event"
	octetMsg := "<134>tls-octet-event"
	var buf bytes.Buffer
	buf.WriteString(nlMsg + "\n")
	fmt.Fprintf(&buf, "%d %s", len(octetMsg), octetMsg)

	if _, err := conn.Write(buf.Bytes()); err != nil {
		t.Fatalf("tls write: %v", err)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return writer.count() == 2
	}, "both TLS syslog messages flushed")

	seen := map[string]bool{}
	for _, ev := range writer.snapshot() {
		if ev.LogType != "tls" {
			t.Fatalf("expected protocol tls, got %q", ev.LogType)
		}
		seen[ev.RawMessage] = true
	}
	if !seen[nlMsg] || !seen[octetMsg] {
		t.Fatalf("missing TLS events: %+v", seen)
	}
}
