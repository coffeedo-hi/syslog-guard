package parser

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"syslog-guard/internal/model"
)

// IsWindows detects Windows Event Log messages (NXLog JSON, Winlogbeat JSON, CEF, Snare, or plain text).
func IsWindows(msg, appName string) bool {
	if msg == "" && appName == "" {
		return false
	}

	lowerApp := strings.ToLower(appName)
	if strings.Contains(lowerApp, "nxlog") || strings.Contains(lowerApp, "mswineventlog") ||
		strings.Contains(lowerApp, "winlogbeat") || strings.Contains(lowerApp, "microsoft-windows") {
		return true
	}

	trimmed := strings.TrimSpace(msg)
	if strings.HasPrefix(trimmed, "MSWinEventLog\t") {
		return true
	}
	if strings.HasPrefix(trimmed, "CEF:0|Microsoft|") || strings.HasPrefix(trimmed, "CEF:0|microsoft|") {
		return true
	}
	if strings.HasPrefix(trimmed, "CEF:0|") {
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "microsoft") || strings.Contains(lower, "windows") ||
			strings.Contains(lower, "externalid=") && (strings.Contains(lower, "duser=") || strings.Contains(lower, "suser=")) {
			return true
		}
	}
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		if strings.Contains(trimmed, `"EventID"`) || strings.Contains(trimmed, `"event_id"`) ||
			strings.Contains(trimmed, `"winlog"`) || strings.Contains(trimmed, `"SourceModuleName"`) ||
			(strings.Contains(trimmed, `"Channel"`) && strings.Contains(trimmed, `"SourceName"`)) {
			return true
		}
	}

	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "microsoft-windows-") ||
		strings.Contains(lower, "windows security") ||
		strings.Contains(lower, "mswineventlog") {
		return true
	}
	if (strings.Contains(lower, "eventid") || strings.Contains(lower, "event id")) &&
		(strings.Contains(lower, "security") || strings.Contains(lower, "logon") || strings.Contains(lower, "windows")) {
		return true
	}

	return false
}

// ParseWindows parses Windows Event logs with priority: JSON -> CEF -> Snare -> Plain-text.
func ParseWindows(ev *model.SyslogEvent, msg string) bool {
	if ev == nil {
		return false
	}

	ev.Vendor = model.VendorMicrosoft
	ev.Product = model.ProductWindowsServer
	if ev.ExtraFields == nil {
		ev.ExtraFields = make(map[string]any, 16)
	}

	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		ev.ParseError = true
		return true
	}

	// Priority 1: JSON (NXLog CE flat JSON or Winlogbeat nested JSON)
	if strings.HasPrefix(trimmed, "{") {
		if parseWindowsJSON(ev, trimmed) {
			return true
		}
	}

	// Priority 2: CEF
	if strings.HasPrefix(trimmed, "CEF:0|") {
		if parseWindowsCEF(ev, trimmed) {
			return true
		}
	}

	// Priority 3: Snare tab-delimited
	if strings.HasPrefix(trimmed, "MSWinEventLog\t") {
		if parseWindowsSnare(ev, trimmed) {
			return true
		}
	}

	// Priority 4: Plain-text fallback
	parseWindowsPlain(ev, trimmed)
	return true
}

func parseWindowsJSON(ev *model.SyslogEvent, raw string) bool {
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return false
	}

	// Flatten Winlogbeat nested sections into a case-insensitive lookup map.
	flat := make(map[string]string, len(data)*2)
	collectJSONFlat(flat, "", data)

	// Promoted fields
	ev.LogType = firstNonEmpty(flat, "channel", "winlog.channel")
	ev.EventID = normalizeEventID(firstNonEmpty(flat, "eventid", "event_id", "winlog.event_id", "event.code"))
	ev.LogSubtype = firstNonEmpty(flat, "sourcename", "providername", "winlog.provider_name", "provider")

	if host := firstNonEmpty(flat, "hostname", "computername", "winlog.computer_name", "host.name"); host != "" {
		ev.SourceHost = host
	}

	ev.UserName = firstNonEmpty(flat,
		"targetusername", "winlog.event_data.targetusername",
		"accountname", "winlog.event_data.accountname",
		"user.name", "subjectusername", "winlog.event_data.subjectusername",
	)
	if ev.UserName == "-" {
		ev.UserName = ""
	}

	ev.SrcIP = firstNonEmpty(flat,
		"ipaddress", "winlog.event_data.ipaddress",
		"sourcenetworkaddress", "winlog.event_data.sourcenetworkaddress",
		"source.ip", "clientaddress",
	)
	if ev.SrcIP == "-" {
		ev.SrcIP = ""
	}

	ev.SrcPort = parsePort(firstNonEmpty(flat, "ipport", "winlog.event_data.ipport", "source.port"))

	// EventTime
	if ts := firstNonEmpty(flat, "eventtime", "eventreceivedtime", "utctime", "@timestamp", "timestamp"); ts != "" {
		if t, err := parseISO8601(ts); err == nil {
			ev.EventTime = model.FormatUTC(t)
		}
	}

	// Severity mapping
	sevText := firstNonEmpty(flat, "severity", "level", "eventtype", "log.level")
	if sevText != "" {
		ev.Severity = mapWindowsSeverity(sevText, ev.Severity)
	}

	// Extract known ExtraFields with canonical casing.
	canonicalCopy := []struct {
		canon string
		keys  []string
	}{
		{"Severity", []string{"severity"}},
		{"Level", []string{"level", "log.level"}},
		{"EventType", []string{"eventtype"}},
		{"TargetUserName", []string{"targetusername", "winlog.event_data.targetusername"}},
		{"TargetDomainName", []string{"targetdomainname", "winlog.event_data.targetdomainname"}},
		{"SubjectUserName", []string{"subjectusername", "winlog.event_data.subjectusername"}},
		{"SubjectDomainName", []string{"subjectdomainname", "winlog.event_data.subjectdomainname"}},
		{"LogonType", []string{"logontype", "winlog.event_data.logontype"}},
		{"WorkstationName", []string{"workstationname", "winlog.event_data.workstationname"}},
		{"Status", []string{"status", "winlog.event_data.status"}},
		{"SubStatus", []string{"substatus", "winlog.event_data.substatus"}},
		{"FailureReason", []string{"failurereason", "winlog.event_data.failurereason"}},
		{"NewProcessName", []string{"newprocessname", "winlog.event_data.newprocessname"}},
		{"ProcessName", []string{"processname", "winlog.event_data.processname", "process.name"}},
		{"CommandLine", []string{"commandline", "winlog.event_data.commandline", "process.command_line"}},
		{"ParentProcessName", []string{"parentprocessname", "winlog.event_data.parentprocessname", "process.parent.name"}},
		{"ObjectName", []string{"objectname", "winlog.event_data.objectname"}},
		{"AccessMask", []string{"accessmask", "winlog.event_data.accessmask"}},
		{"ShareName", []string{"sharename", "winlog.event_data.sharename"}},
		{"ServiceName", []string{"servicename", "winlog.event_data.servicename", "service.name"}},
		{"StartType", []string{"starttype", "winlog.event_data.starttype"}},
		{"TaskName", []string{"taskname", "winlog.event_data.taskname"}},
		{"MemberName", []string{"membername", "winlog.event_data.membername"}},
		{"MemberSid", []string{"membersid", "winlog.event_data.membersid"}},
		{"GroupName", []string{"groupname", "winlog.event_data.groupname"}},
		{"TargetServerName", []string{"targetservername", "winlog.event_data.targetservername"}},
		{"Message", []string{"message", "event.original"}},
	}
	for _, spec := range canonicalCopy {
		if v := firstNonEmpty(flat, spec.keys...); v != "" && v != "-" {
			ev.ExtraFields[spec.canon] = v
		}
	}

	// Retain remaining non-promoted flat top-level fields for completeness.
	for k, v := range data {
		lk := strings.ToLower(k)
		if isPromotedWindowsKey(lk) {
			continue
		}
		if _, exists := ev.ExtraFields[k]; exists {
			continue
		}
		switch tv := v.(type) {
		case string:
			if strings.TrimSpace(tv) != "" && tv != "-" {
				ev.ExtraFields[k] = tv
			}
		case map[string]any, []any:
			// Already flattened into canonical fields where relevant
		default:
			if tv != nil {
				ev.ExtraFields[k] = tv
			}
		}
	}

	return true
}

func collectJSONFlat(out map[string]string, prefix string, m map[string]any) {
	for k, v := range m {
		if v == nil {
			continue
		}
		lk := strings.ToLower(k)
		fullKey := lk
		if prefix != "" {
			fullKey = prefix + "." + lk
		}
		switch tv := v.(type) {
		case map[string]any:
			collectJSONFlat(out, fullKey, tv)
		case string:
			trimmed := strings.TrimSpace(tv)
			if trimmed != "" {
				if _, exists := out[fullKey]; !exists {
					out[fullKey] = trimmed
				}
				if prefix == "" {
					out[lk] = trimmed
				}
			}
		case float64:
			var s string
			if tv == float64(int64(tv)) {
				s = strconv.FormatInt(int64(tv), 10)
			} else {
				s = strconv.FormatFloat(tv, 'f', -1, 64)
			}
			out[fullKey] = s
			if prefix == "" {
				out[lk] = s
			}
		case bool:
			s := strconv.FormatBool(tv)
			out[fullKey] = s
			if prefix == "" {
				out[lk] = s
			}
		default:
			s := fmt.Sprintf("%v", tv)
			out[fullKey] = s
			if prefix == "" {
				out[lk] = s
			}
		}
	}
}

func parseWindowsCEF(ev *model.SyslogEvent, raw string) bool {
	// CEF:0|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
	parts := splitCEFHeader(raw, 8)
	if len(parts) < 7 {
		return false
	}

	ev.EventID = normalizeEventID(parts[4])
	ev.LogSubtype = parts[2]
	if parts[5] != "" {
		ev.ExtraFields["Message"] = parts[5]
	}
	if parts[6] != "" {
		ev.ExtraFields["Severity"] = parts[6]
		ev.Severity = mapWindowsSeverity(parts[6], ev.Severity)
	}

	if len(parts) == 8 && parts[7] != "" {
		ext := parseCEFExtensions(parts[7])
		if v := ext["externalId"]; v != "" && ev.EventID == "" {
			ev.EventID = normalizeEventID(v)
		}
		if v := ext["duser"]; v != "" {
			ev.UserName = v
			ev.ExtraFields["TargetUserName"] = v
		}
		if v := ext["suser"]; v != "" {
			ev.ExtraFields["SubjectUserName"] = v
			if ev.UserName == "" {
				ev.UserName = v
			}
		}
		if v := ext["src"]; v != "" {
			ev.SrcIP = v
		}
		if v := ext["spt"]; v != "" {
			ev.SrcPort = parsePort(v)
		}
		if v := ext["dst"]; v != "" {
			ev.DstIP = v
		}
		if v := ext["dpt"]; v != "" {
			ev.DstPort = parsePort(v)
		}
		if v := ext["dhost"]; v != "" && ev.SourceHost == "" {
			ev.SourceHost = v
		}
		if v := ext["msg"]; v != "" {
			ev.ExtraFields["Message"] = v
		}
		for k, v := range ext {
			if _, exists := ev.ExtraFields[k]; !exists && v != "" {
				ev.ExtraFields[k] = v
			}
		}
	}

	return true
}

func splitCEFHeader(s string, maxParts int) []string {
	parts := make([]string, 0, maxParts)
	var sb strings.Builder
	n := len(s)
	for i := 0; i < n; i++ {
		if len(parts) == maxParts-1 {
			parts = append(parts, s[i:])
			return parts
		}
		ch := s[i]
		if ch == '\\' && i+1 < n && (s[i+1] == '|' || s[i+1] == '\\') {
			sb.WriteByte(s[i+1])
			i++
			continue
		}
		if ch == '|' {
			parts = append(parts, sb.String())
			sb.Reset()
			continue
		}
		sb.WriteByte(ch)
	}
	parts = append(parts, sb.String())
	return parts
}

// parseCEFExtensions parses CEF extension "k=v k2=v2" in linear time.
func parseCEFExtensions(s string) map[string]string {
	ext := make(map[string]string, 16)
	type span struct {
		key      string
		valStart int
		eqIdx    int
	}
	var found []span
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i] == '=' {
			// Check if escaped
			if i > 0 && s[i-1] == '\\' {
				continue
			}
			// Walk backwards to get key
			kEnd := i
			kStart := i
			for kStart > 0 && isKVKeyChar(s[kStart-1]) {
				kStart--
			}
			if kStart == kEnd {
				continue
			}
			if kStart > 0 && s[kStart-1] != ' ' && s[kStart-1] != '\t' {
				continue
			}
			found = append(found, span{key: s[kStart:kEnd], valStart: i + 1, eqIdx: kStart})
		}
	}
	for i, sp := range found {
		valEnd := n
		if i+1 < len(found) {
			valEnd = found[i+1].eqIdx
		}
		val := strings.TrimSpace(s[sp.valStart:valEnd])
		val = unescapeCEFValue(val)
		ext[sp.key] = val
	}
	return ext
}

func unescapeCEFValue(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case '=', '\\', '|':
				sb.WriteByte(s[i+1])
			default:
				sb.WriteByte(s[i])
				sb.WriteByte(s[i+1])
			}
			i++
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func parseWindowsSnare(ev *model.SyslogEvent, raw string) bool {
	// MSWinEventLog\tCrit\tSource\tCounter\tTime\tEventID\tProvider\tUser\tSIDType\tEventLogType\tComputer\tCategoryString\tDataString\tExpandedString
	fields := strings.Split(raw, "\t")
	if len(fields) < 6 {
		ev.ParseError = true
		return true
	}

	ev.LogType = strings.TrimSpace(fields[2])
	ev.EventID = normalizeEventID(fields[5])

	if len(fields) > 6 {
		ev.LogSubtype = strings.TrimSpace(fields[6])
	}
	if len(fields) > 7 {
		u := strings.TrimSpace(fields[7])
		if u != "" && u != "N/A" && u != "-" {
			ev.UserName = u
		}
	}
	if len(fields) > 9 {
		ev.ExtraFields["EventType"] = strings.TrimSpace(fields[9])
	}
	if len(fields) > 10 {
		comp := strings.TrimSpace(fields[10])
		if comp != "" {
			ev.SourceHost = comp
		}
	}
	if len(fields) > 4 {
		ts := strings.TrimSpace(fields[4])
		if t, err := parseSnareTime(ts); err == nil {
			ev.EventTime = model.FormatUTC(t)
		}
	}
	if len(fields) > 1 {
		crit := strings.TrimSpace(fields[1])
		if crit != "" {
			ev.ExtraFields["Severity"] = crit
			if c, err := strconv.Atoi(crit); err == nil && c >= 0 && c <= 7 {
				ev.Severity = c
			}
		}
	}

	// Best message text from trailing fields
	if len(fields) > 13 && strings.TrimSpace(fields[13]) != "" {
		ev.ExtraFields["Message"] = strings.TrimSpace(fields[13])
	} else if len(fields) > 12 && strings.TrimSpace(fields[12]) != "" {
		ev.ExtraFields["Message"] = strings.TrimSpace(fields[12])
	}

	// Extract common fields from Snare message text (e.g., Logon Type, Source Network Address)
	if msgText, ok := ev.ExtraFields["Message"].(string); ok {
		extractWindowsTextFields(ev, msgText)
	}

	return true
}

func parseSnareTime(s string) (time.Time, error) {
	layouts := []string{
		"Mon Jan 02 15:04:05 2006",
		"Mon Jan 2 15:04:05 2006",
		"Mon Jan _2 15:04:05 2006",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, &time.ParseError{Value: s}
}

func parseWindowsPlain(ev *model.SyslogEvent, raw string) {
	ev.ExtraFields["Message"] = raw
	eventID := extractPlainEventID(raw)
	if eventID != "" {
		ev.EventID = eventID
	} else {
		ev.ParseError = true
	}
	extractWindowsTextFields(ev, raw)
}

func extractPlainEventID(s string) string {
	lower := strings.ToLower(s)
	markers := []string{"eventid=", "eventid:", "eventid ", "event id=", "event id:", "event id "}
	for _, m := range markers {
		idx := strings.Index(lower, m)
		if idx < 0 {
			continue
		}
		start := idx + len(m)
		for start < len(s) && (s[start] == ' ' || s[start] == ':' || s[start] == '=' || s[start] == '#') {
			start++
		}
		end := start
		for end < len(s) && s[end] >= '0' && s[end] <= '9' && end-start < 6 {
			end++
		}
		if end > start {
			return s[start:end]
		}
	}
	return ""
}

func extractWindowsTextFields(ev *model.SyslogEvent, text string) {
	pairs := []struct {
		marker string
		apply  func(string)
	}{
		{"logon type:", func(v string) {
			if _, ok := ev.ExtraFields["LogonType"]; !ok {
				ev.ExtraFields["LogonType"] = firstWord(v)
			}
		}},
		{"source network address:", func(v string) {
			if ev.SrcIP == "" && v != "-" {
				ev.SrcIP = firstWord(v)
			}
		}},
		{"ipaddress:", func(v string) {
			if ev.SrcIP == "" && v != "-" {
				ev.SrcIP = firstWord(v)
			}
		}},
		{"account name:", func(v string) {
			if ev.UserName == "" && v != "-" {
				ev.UserName = firstWord(v)
			}
		}},
		{"sub status:", func(v string) {
			if _, ok := ev.ExtraFields["SubStatus"]; !ok {
				ev.ExtraFields["SubStatus"] = firstWord(v)
			}
		}},
		{"status:", func(v string) {
			if _, ok := ev.ExtraFields["Status"]; !ok && strings.HasPrefix(strings.ToLower(firstWord(v)), "0x") {
				ev.ExtraFields["Status"] = firstWord(v)
			}
		}},
		{"failure reason:", func(v string) {
			if _, ok := ev.ExtraFields["FailureReason"]; !ok {
				ev.ExtraFields["FailureReason"] = strings.TrimSpace(v)
			}
		}},
	}

	lower := strings.ToLower(text)
	for _, p := range pairs {
		idx := strings.Index(lower, p.marker)
		if idx < 0 {
			continue
		}
		rest := text[idx+len(p.marker):]
		rest = strings.TrimLeft(rest, " \t")
		// Cut at newline or multiple spaces
		if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
			rest = rest[:nl]
		}
		rest = strings.TrimSpace(rest)
		if rest != "" {
			p.apply(rest)
		}
	}
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, " \t,;)"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func normalizeEventID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "#")
	if s == "" || s == "-" {
		return ""
	}
	return s
}

func firstNonEmpty(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func mapWindowsSeverity(s string, fallback int) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "1", "fatal":
		return 2
	case "error", "err", "2", "audit_failure", "failure":
		return 3
	case "warning", "warn", "3":
		return 4
	case "notice", "4":
		return 5
	case "info", "information", "informational", "audit_success", "0":
		return 6
	case "verbose", "debug", "5":
		return 7
	default:
		return fallback
	}
}

func isPromotedWindowsKey(lk string) bool {
	switch lk {
	case "channel", "eventid", "event_id", "sourcename", "providername",
		"hostname", "computername", "targetusername", "accountname",
		"ipaddress", "sourcenetworkaddress", "ipport", "eventtime",
		"eventreceivedtime", "utctime", "@timestamp", "timestamp":
		return true
	default:
		return false
	}
}
