package parser

import (
	"time"
	"unicode/utf8"

	"syslog-guard/internal/model"
	"syslog-guard/internal/translator"
)

// Engine runs the two-stage syslog parsing and Traditional Chinese translation pipeline.
type Engine struct{}

// NewEngine creates a new parser Engine.
func NewEngine() *Engine {
	return &Engine{}
}

var defaultEngine = NewEngine()

// Parse parses a RawPacket using the default Engine.
func Parse(pkt model.RawPacket) *model.SyslogEvent {
	return defaultEngine.Parse(pkt)
}

// Parse runs Stage 1 header parsing, Stage 2 vendor/product parsing, and Stage 3
// Traditional Chinese translation. A recover guard guarantees it never panics.
func (e *Engine) Parse(pkt model.RawPacket) (ev *model.SyslogEvent) {
	receivedAt := pkt.ReceivedAt
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	} else {
		receivedAt = receivedAt.UTC()
	}

	raw := string(pkt.Payload)
	ev = &model.SyslogEvent{
		ReceivedAt:  model.FormatUTC(receivedAt),
		EventTime:   model.FormatUTC(receivedAt),
		SourceIP:    pkt.SourceIP,
		Vendor:      model.VendorUnknown,
		Product:     model.ProductUnknown,
		Facility:    defaultFacility,
		Severity:    defaultSeverity,
		RawMessage:  raw,
		ExtraFields: map[string]any{},
	}

	defer func() {
		if r := recover(); r != nil {
			ev.ParseError = true
			if ev.Vendor == "" {
				ev.Vendor = model.VendorUnknown
			}
			if ev.Product == "" {
				ev.Product = model.ProductUnknown
			}
			translator.Translate(ev)
		}
	}()

	// Empty or clearly binary/corrupt payload
	if len(pkt.Payload) == 0 || isBinaryGarbage(pkt.Payload) {
		ev.ParseError = true
		translator.Translate(ev)
		return ev
	}

	// Stage 1: Syslog header parsing
	hdr := ParseHeader(raw, receivedAt)
	ev.Facility = hdr.Facility
	ev.Severity = hdr.Severity
	ev.EventTime = model.FormatUTC(hdr.EventTime)
	ev.SourceHost = hdr.Hostname

	msg := hdr.Message

	// Stage 2: Vendor/product routing (FortiGate -> Windows -> Switch -> Fallback)
	switch {
	case IsFortiGate(msg):
		if !ParseFortiGate(ev, msg) {
			ev.Vendor = model.VendorUnknown
			ev.Product = model.ProductUnknown
			ev.ParseError = true
		}
	case IsWindows(msg, hdr.AppName):
		ParseWindows(ev, msg)
	case IsSwitch(msg, hdr.Hostname, hdr.AppName):
		if !ParseSwitch(ev, msg, hdr.Hostname, hdr.AppName) {
			ev.Vendor = model.VendorUnknown
			ev.Product = model.ProductUnknown
			if !hdr.HasPRI {
				ev.ParseError = true
			}
		}
	default:
		ev.Vendor = model.VendorUnknown
		ev.Product = model.ProductUnknown
		if msg != "" {
			ev.ExtraFields["msg"] = msg
		}
		if !hdr.HasPRI && hdr.Format == "plain" {
			ev.ParseError = true
		}
	}

	// Stage 3: Taiwan Traditional Chinese plain-language translation
	translator.Translate(ev)
	return ev
}

func isBinaryGarbage(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if !utf8.Valid(b) {
		// Allow minor encoding glitches only if most bytes are printable ASCII.
		ctrl := 0
		for _, c := range b {
			if c < 0x20 && c != '\r' && c != '\n' && c != '\t' {
				ctrl++
			} else if c >= 0x80 {
				ctrl++
			}
		}
		if ctrl*5 >= len(b) { // >= 20% non-printable/non-ASCII invalid UTF-8
			return true
		}
	}
	ctrl := 0
	for _, c := range b {
		if c == 0x00 || (c < 0x09) || (c > 0x0d && c < 0x20) || c == 0x7f {
			ctrl++
		}
	}
	// Strip-tolerant for trailing NULs: only count non-trailing control chars.
	trimmedLen := len(b)
	for trimmedLen > 0 && (b[trimmedLen-1] == 0x00 || b[trimmedLen-1] == '\r' || b[trimmedLen-1] == '\n') {
		trimmedLen--
	}
	if trimmedLen == 0 {
		return true
	}
	ctrl = 0
	for i := 0; i < trimmedLen; i++ {
		c := b[i]
		if c == 0x00 || (c < 0x09) || (c > 0x0d && c < 0x20) || c == 0x7f {
			ctrl++
		}
	}
	return ctrl*10 >= trimmedLen // >= 10% control bytes
}
