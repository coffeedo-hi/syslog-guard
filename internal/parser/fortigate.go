package parser

import (
	"strconv"
	"strings"
	"time"

	"syslog-guard/internal/model"
)

var fortiGateExtraKeys = []string{
	"devid", "vd", "level", "proto", "dstintf",
	"transip", "transport", "policyname",
	"sentbyte", "rcvdbyte", "duration", "sessionid",
	"group", "app", "appcat", "service",
	"attack", "virus", "msg", "url", "hostname",
	"remip", "tunneltype", "reason", "logid",
	"crscore", "crlevel", "cfgpath", "cfgattr",
}

var fortiLevelToSeverity = map[string]int{
	"emergency":   0,
	"alert":       1,
	"critical":    2,
	"error":       3,
	"warning":     4,
	"notice":      5,
	"information": 6,
	"info":        6,
	"debug":       7,
}

// IsFortiGate detects FortiGate KV syslog messages using fast substring checks.
func IsFortiGate(msg string) bool {
	if msg == "" {
		return false
	}
	if strings.Contains(msg, "devid=") || strings.Contains(msg, "logid=") {
		return true
	}
	if strings.Contains(msg, "subtype=") && strings.Contains(msg, "type=") {
		return true
	}
	if strings.Contains(msg, "srcip=") && strings.Contains(msg, "policyid=") {
		return true
	}
	return false
}

// ParseFortiGate parses a FortiGate KV message into ev using a linear-time O(n)
// state machine with zero backtracking regexes.
func ParseFortiGate(ev *model.SyslogEvent, msg string) bool {
	if ev == nil || msg == "" {
		return false
	}

	kv, unclosed := parseFortiKV(msg)
	if len(kv) == 0 {
		return false
	}

	ev.Vendor = model.VendorFortinet
	ev.Product = model.ProductFortiGate
	if unclosed {
		ev.ParseError = true
	}

	// Normalize legacy FortiOS field typos.
	if v, ok := kv["tranip"]; ok && kv["transip"] == "" {
		kv["transip"] = v
	}
	if v, ok := kv["tranport"]; ok && kv["transport"] == "" {
		kv["transport"] = v
	}

	// Promoted columns
	ev.LogType = kv["type"]
	ev.LogSubtype = kv["subtype"]
	ev.Action = kv["action"]
	ev.PolicyID = kv["policyid"]

	if srcIP := kv["srcip"]; srcIP != "" {
		ev.SrcIP = srcIP
	} else if remIP := kv["remip"]; remIP != "" {
		ev.SrcIP = remIP
	}
	ev.SrcPort = parsePort(kv["srcport"])
	ev.DstIP = kv["dstip"]
	ev.DstPort = parsePort(kv["dstport"])
	ev.UserName = kv["user"]
	ev.InterfaceName = kv["srcintf"]

	if ev.SourceHost == "" && kv["devname"] != "" {
		ev.SourceHost = kv["devname"]
	}

	// Map FortiGate level to syslog severity 0-7 if present.
	if lvl := strings.ToLower(kv["level"]); lvl != "" {
		if sev, ok := fortiLevelToSeverity[lvl]; ok {
			ev.Severity = sev
		}
	}

	// Parse FortiGate date + time (+ optional tz) when valid.
	if d, t := kv["date"], kv["time"]; d != "" && t != "" {
		if parsedTime, ok := parseFortiDateTime(d, t, kv["tz"]); ok {
			ev.EventTime = model.FormatUTC(parsedTime)
		}
	}

	// ExtraFields (preserve all spec fields)
	if ev.ExtraFields == nil {
		ev.ExtraFields = make(map[string]any, 16)
	}
	for _, k := range fortiGateExtraKeys {
		if v, ok := kv[k]; ok && v != "" {
			ev.ExtraFields[k] = v
		}
	}

	return true
}

// parseFortiKV is a strict O(n) single-pass state machine for FortiGate key=value pairs.
// It handles unquoted values, double-quoted values with \" and \\ escapes, empty values,
// trailing whitespace, and unclosed double quotes without panicking or backtracking.
func parseFortiKV(msg string) (map[string]string, bool) {
	fields := make(map[string]string, 24)
	n := len(msg)
	i := 0
	unclosed := false

	for i < n {
		// Skip whitespace and commas/semicolons
		for i < n && (msg[i] == ' ' || msg[i] == '\t' || msg[i] == '\r' || msg[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}

		// Read key
		keyStart := i
		for i < n && isKVKeyChar(msg[i]) {
			i++
		}
		if i == keyStart || i >= n || msg[i] != '=' {
			// Not a valid key=value token; skip until next whitespace.
			for i < n && msg[i] != ' ' && msg[i] != '\t' && msg[i] != '\r' && msg[i] != '\n' {
				i++
			}
			continue
		}

		key := msg[keyStart:i]
		i++ // consume '='

		if i >= n {
			fields[key] = ""
			break
		}

		var val string
		if msg[i] == '"' {
			i++ // consume opening quote
			var sb strings.Builder
			closed := false
			for i < n {
				ch := msg[i]
				if ch == '\\' && i+1 < n {
					next := msg[i+1]
					if next == '"' || next == '\\' {
						sb.WriteByte(next)
						i += 2
						continue
					}
				}
				if ch == '"' {
					i++ // consume closing quote
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			val = sb.String()
			if !closed {
				unclosed = true
			}
			// Consume any trailing non-whitespace junk attached right after closing quote
			for i < n && msg[i] != ' ' && msg[i] != '\t' && msg[i] != '\r' && msg[i] != '\n' {
				i++
			}
		} else {
			valStart := i
			for i < n && msg[i] != ' ' && msg[i] != '\t' && msg[i] != '\r' && msg[i] != '\n' {
				i++
			}
			val = msg[valStart:i]
		}

		fields[key] = val
	}

	return fields, unclosed
}

func isKVKeyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func parsePort(s string) int {
	if s == "" {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 0 || p > 65535 {
		return 0
	}
	return p
}

func parseFortiDateTime(dateStr, timeStr, tz string) (time.Time, bool) {
	if tz != "" {
		normalizedTZ := strings.ReplaceAll(tz, ":", "")
		if t, err := time.Parse("2006-01-02 15:04:05 -0700", dateStr+" "+timeStr+" "+normalizedTZ); err == nil {
			return t.UTC(), true
		}
	}
	if t, err := time.Parse("2006-01-02 15:04:05", dateStr+" "+timeStr); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}
