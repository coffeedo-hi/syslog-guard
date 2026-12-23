package parser

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"syslog-guard/internal/model"
)

func TestParseHeader(t *testing.T) {
	ref := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("RFC5424 with SD and UTF-8 BOM", func(t *testing.T) {
		raw := "<134>1 2026-01-02T03:04:05.123Z fw01.corp app1 999 ID47 [meta sequenceId=\"1\" note=\"a\\]b\"] \xEF\xBB\xBFhello world\r\n\x00"
		h := ParseHeader(raw, ref)
		if !h.HasPRI || h.Format != "rfc5424" {
			t.Fatalf("unexpected header: %+v", h)
		}
		if h.Facility != 16 || h.Severity != 6 {
			t.Fatalf("got pri %d/%d, want 16/6", h.Facility, h.Severity)
		}
		if h.Hostname != "fw01.corp" || h.AppName != "app1" {
			t.Fatalf("unexpected host/app: %q / %q", h.Hostname, h.AppName)
		}
		if h.Message != "hello world" {
			t.Fatalf("got message %q, want %q", h.Message, "hello world")
		}
		if got := model.FormatUTC(h.EventTime); got != "2026-01-02T03:04:05.123Z" {
			t.Fatalf("got time %s, want 2026-01-02T03:04:05.123Z", got)
		}
	})

	t.Run("RFC5424 NILVALUE fields", func(t *testing.T) {
		raw := "<13>1 - - - - - - plain msg"
		h := ParseHeader(raw, ref)
		if h.Format != "rfc5424" || h.Hostname != "" || h.AppName != "" || h.Message != "plain msg" {
			t.Fatalf("unexpected header: %+v", h)
		}
		if !h.EventTime.Equal(ref) {
			t.Fatalf("got time %v, want %v", h.EventTime, ref)
		}
	})

	t.Run("RFC3164 single-digit day and Dec-Jan rollover", func(t *testing.T) {
		raw := "<132>Dec 31 23:59:59 sw01 %LINK-3-UPDOWN: Port 1 link down"
		h := ParseHeader(raw, ref) // ref is 2026-01-02 -> Dec 31 must be 2025!
		if !h.HasPRI || h.Format != "rfc3164" {
			t.Fatalf("unexpected header: %+v", h)
		}
		if h.Facility != 16 || h.Severity != 4 {
			t.Fatalf("got %d/%d, want 16/4", h.Facility, h.Severity)
		}
		if h.EventTime.Year() != 2025 || h.EventTime.Month() != time.December || h.EventTime.Day() != 31 {
			t.Fatalf("rollover failed: %v", h.EventTime)
		}
		if h.Hostname != "sw01" {
			t.Fatalf("got host %q, want sw01", h.Hostname)
		}

		rawSingleDay := "<134>Jan  5 08:01:02 host1 sshd[123]: Accepted password"
		h2 := ParseHeader(rawSingleDay, ref)
		if h2.Format != "rfc3164" || h2.EventTime.Day() != 5 || h2.AppName != "sshd" {
			t.Fatalf("unexpected single-day header: %+v", h2)
		}
	})

	t.Run("Missing PRI plain fallback", func(t *testing.T) {
		raw := "just a plain message without pri\r\n"
		h := ParseHeader(raw, ref)
		if h.HasPRI || h.Format != "plain" || h.Facility != 1 || h.Severity != 6 {
			t.Fatalf("unexpected fallback: %+v", h)
		}
		if h.Message != "just a plain message without pri" {
			t.Fatalf("got message %q", h.Message)
		}
	})

	t.Run("Invalid PRI out of range", func(t *testing.T) {
		raw := "<999>not a valid pri"
		h := ParseHeader(raw, ref)
		if h.HasPRI || h.Format != "plain" {
			t.Fatalf("expected plain fallback, got %+v", h)
		}
	})
}

func TestParseFortiGateSamples(t *testing.T) {
	lines := readSampleLines(t, "testdata/fortigate_samples.log")
	if len(lines) != 4 {
		t.Fatalf("expected 4 fortigate lines, got %d", len(lines))
	}
	now := time.Date(2026, 10, 15, 10, 30, 0, 0, time.UTC)

	// 1. Traffic deny + tranip/tranport normalization
	ev0 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.168.1.1", Payload: []byte(lines[0])})
	if ev0.Vendor != model.VendorFortinet || ev0.Product != model.ProductFortiGate {
		t.Fatalf("wrong vendor/product: %s/%s", ev0.Vendor, ev0.Product)
	}
	if ev0.ParseError || ev0.Action != "deny" || ev0.PolicyID != "12" || ev0.SrcIP != "198.51.100.12" || ev0.DstIP != "10.0.0.5" || ev0.DstPort != 445 {
		t.Fatalf("unexpected deny event: %+v", ev0)
	}
	if ev0.SourceHost != "FW-HQ-01" || ev0.InterfaceName != "wan1" {
		t.Fatalf("unexpected host/intf: %s / %s", ev0.SourceHost, ev0.InterfaceName)
	}
	if ev0.ExtraFields["transip"] != "203.0.113.1" || ev0.ExtraFields["transport"] != "54321" {
		t.Fatalf("tranip/tranport normalization failed: %+v", ev0.ExtraFields)
	}
	if ev0.CategoryZH != model.CatSecurityBlock || ev0.SummaryZH == "" {
		t.Fatalf("unexpected ZH translation: cat=%s risk=%s sum=%s", ev0.CategoryZH, ev0.RiskLevelZH, ev0.SummaryZH)
	}

	// 2. Traffic accept
	ev1 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.168.1.1", Payload: []byte(lines[1])})
	if ev1.Action != "accept" || ev1.RiskLevelZH != model.RiskNormal || ev1.CategoryZH != model.CatNetwork {
		t.Fatalf("unexpected accept event: %+v", ev1)
	}

	// 3. UTM IPS with escaped quotes
	ev2 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.168.1.1", Payload: []byte(lines[2])})
	if ev2.RiskLevelZH != model.RiskDanger || ev2.CategoryZH != model.CatSecurityBlock {
		t.Fatalf("expected danger/security_block for IPS, got %s/%s", ev2.RiskLevelZH, ev2.CategoryZH)
	}
	msg, _ := ev2.ExtraFields["msg"].(string)
	if !strings.Contains(msg, `"critical"`) {
		t.Fatalf("escaped quotes not preserved: %q", msg)
	}

	// 4. SSL VPN login fail (remip -> SrcIP)
	ev3 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.168.1.1", Payload: []byte(lines[3])})
	if ev3.SrcIP != "203.0.113.8" || ev3.UserName != "bob" || ev3.RiskLevelZH != model.RiskWarning || ev3.CategoryZH != model.CatLogin {
		t.Fatalf("unexpected vpn fail event: %+v", ev3)
	}
}

func TestParseFortiGateUnclosedQuote(t *testing.T) {
	raw := `<189>date=2026-10-15 time=10:20:30 devname="FW-01" devid="FG100" type="traffic" subtype="forward" srcip=10.0.0.2 action="deny" msg="unclosed quoted message`
	ev := Parse(model.RawPacket{ReceivedAt: time.Now().UTC(), SourceIP: "10.0.0.1", Payload: []byte(raw)})
	if !ev.ParseError {
		t.Fatalf("expected ParseError=true for unclosed quote")
	}
	if ev.RawMessage != raw {
		t.Fatalf("raw message not preserved")
	}
	if ev.SrcIP != "10.0.0.2" || ev.Action != "deny" || ev.SourceHost != "FW-01" {
		t.Fatalf("parsed fields lost on unclosed quote: %+v", ev)
	}
}

func TestParseWindowsSamplesAndFormats(t *testing.T) {
	now := time.Date(2026, 10, 15, 2, 30, 0, 0, time.UTC)

	// NXLog JSON samples
	lines := readSampleLines(t, "testdata/windows_samples.log")
	if len(lines) != 5 {
		t.Fatalf("expected 5 windows lines, got %d", len(lines))
	}
	wantIDs := []string{"4624", "4625", "4720", "4688", "7045"}
	for i, line := range lines {
		ev := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(line)})
		if ev.Vendor != model.VendorMicrosoft || ev.Product != model.ProductWindowsServer {
			t.Fatalf("line %d wrong vendor/product: %s/%s", i, ev.Vendor, ev.Product)
		}
		if ev.EventID != wantIDs[i] {
			t.Fatalf("line %d got EventID %q, want %q", i, ev.EventID, wantIDs[i])
		}
		if ev.SummaryZH == "" || ev.RiskLevelZH == "" || ev.CategoryZH == "" {
			t.Fatalf("line %d missing ZH translation", i)
		}
	}
	// 4625 check
	ev4625 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(lines[1])})
	if !strings.Contains(ev4625.SummaryZH, "密碼輸入錯誤") || !strings.Contains(ev4625.SummaryZH, "198.51.100.77") {
		t.Fatalf("unexpected 4625 summary: %s", ev4625.SummaryZH)
	}
	// 4688 suspicious powershell -enc -> danger
	ev4688 := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(lines[3])})
	if ev4688.RiskLevelZH != model.RiskDanger {
		t.Fatalf("expected danger for suspicious 4688, got %s (%s)", ev4688.RiskLevelZH, ev4688.SummaryZH)
	}

	// Winlogbeat nested JSON
	wlb := `<134>1 2026-10-15T02:20:30Z DC01 winlogbeat - - - {"@timestamp":"2026-10-15T02:20:30.000Z","host":{"name":"DC01"},"winlog":{"channel":"Security","event_id":4625,"provider_name":"Microsoft-Windows-Security-Auditing","event_data":{"TargetUserName":"bob","LogonType":"3","IpAddress":"198.51.100.44","SubStatus":"0xC0000234"}}}`
	evWLB := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(wlb)})
	if evWLB.EventID != "4625" || evWLB.UserName != "bob" || evWLB.SrcIP != "198.51.100.44" || !strings.Contains(evWLB.SummaryZH, "帳號已鎖定") {
		t.Fatalf("winlogbeat parse failed: %+v", evWLB)
	}

	// CEF
	cef := `<132>Oct 15 10:25:00 DC01 CEF:0|Microsoft|Windows|2022|4625|An account failed to log on|6|externalId=4625 duser=admin src=198.51.100.22 spt=55555 msg=Logon failed`
	evCEF := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(cef)})
	if evCEF.Vendor != model.VendorMicrosoft || evCEF.EventID != "4625" || evCEF.UserName != "admin" || evCEF.SrcIP != "198.51.100.22" || evCEF.SrcPort != 55555 {
		t.Fatalf("CEF parse failed: %+v", evCEF)
	}

	// Snare tab-delimited
	snare := "<134>Oct 15 10:26:00 DC01 MSWinEventLog\t1\tSecurity\t100\tThu Oct 15 10:26:00 2026\t4624\tMicrosoft-Windows-Security-Auditing\tCORP\\alice\tUser\tSuccess Audit\tDC01.corp.local\tLogon\t\tLogon Type: 10 Source Network Address: 10.0.0.99"
	evSnare := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(snare)})
	if evSnare.Vendor != model.VendorMicrosoft || evSnare.EventID != "4624" || evSnare.SrcIP != "10.0.0.99" || evSnare.LogType != "Security" {
		t.Fatalf("Snare parse failed: %+v", evSnare)
	}

	// Plain-text with EventID
	plainOK := `<134>Oct 15 10:27:00 WIN01 Microsoft-Windows-Security-Auditing: EventID=4740 Account Name: jdoe`
	evPlain := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(plainOK)})
	if evPlain.EventID != "4740" || evPlain.UserName != "jdoe" || evPlain.ParseError {
		t.Fatalf("Plain windows parse failed: %+v", evPlain)
	}

	// Plain-text without EventID -> ParseError
	plainBad := `<134>Oct 15 10:27:00 WIN01 Microsoft-Windows-Security-Auditing: something unexpected happened`
	evBad := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.10", Payload: []byte(plainBad)})
	if !evBad.ParseError {
		t.Fatalf("expected ParseError=true when plain Windows log has no EventID")
	}
}

func TestParseSwitchSamples(t *testing.T) {
	lines := readSampleLines(t, "testdata/switch_samples.log")
	if len(lines) != 5 {
		t.Fatalf("expected 5 switch lines, got %d", len(lines))
	}
	now := time.Date(2026, 10, 15, 10, 30, 0, 0, time.UTC)

	tests := []struct {
		vendor string
		action string
		risk   string
	}{
		{model.VendorZyXEL, "link_up", model.RiskNormal},
		{model.VendorDLink, "loop_detected", model.RiskDanger},
		{model.VendorAruba, "link_down", model.RiskNotice},
		{model.VendorHPE, "poe_fault", model.RiskWarning},
		{model.VendorTPLink, "login_fail", model.RiskWarning},
	}

	for i, tc := range tests {
		ev := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.168.10.1", Payload: []byte(lines[i])})
		if ev.Product != model.ProductSwitch || ev.Vendor != tc.vendor {
			t.Fatalf("line %d got %s/%s, want %s/switch", i, ev.Vendor, ev.Product, tc.vendor)
		}
		if ev.Action != tc.action || ev.RiskLevelZH != tc.risk {
			t.Fatalf("line %d got action=%s risk=%s, want action=%s risk=%s (sum=%s)",
				i, ev.Action, ev.RiskLevelZH, tc.action, tc.risk, ev.SummaryZH)
		}
	}
}

func TestParseGarbageAndBinaryNoPanic(t *testing.T) {
	now := time.Now().UTC()
	cases := [][]byte{
		{},
		{0x00, 0x01, 0x02, 0xff, 0xfe, 0x80, 0x90, 0x00, 0x07},
		[]byte("random garbage without syslog header"),
		[]byte("\x00\x00\x00\x00"),
	}
	for i, payload := range cases {
		ev := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "192.0.2.1", Payload: payload})
		if !ev.ParseError {
			t.Fatalf("case %d expected ParseError=true", i)
		}
		if ev.RawMessage != string(payload) {
			t.Fatalf("case %d raw message not preserved", i)
		}
		if ev.SummaryZH == "" || ev.RiskLevelZH == "" || ev.CategoryZH == "" {
			t.Fatalf("case %d empty ZH fields", i)
		}
	}
}

func TestAntiReDoS64KB(t *testing.T) {
	// Construct 64KB adversarial KV payloads
	payloads := []string{
		"<189>devid=FG1 " + strings.Repeat(`a="`, 22000),
		"<189>devid=FG1 msg=\"" + strings.Repeat(`\\\"`, 16000),
		"<189>devid=FG1 " + strings.Repeat("k=", 32000),
	}
	now := time.Now().UTC()
	for i, p := range payloads {
		start := time.Now()
		ev := Parse(model.RawPacket{ReceivedAt: now, SourceIP: "10.0.0.1", Payload: []byte(p)})
		elapsed := time.Since(start)
		if elapsed > 50*time.Millisecond {
			t.Fatalf("payload %d took %v (> 50ms ReDoS limit)", i, elapsed)
		}
		if ev == nil || ev.RawMessage != p {
			t.Fatalf("payload %d event invalid or raw message truncated", i)
		}
	}
}

func readSampleLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return lines
}
