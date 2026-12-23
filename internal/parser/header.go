package parser

import (
	"strconv"
	"strings"
	"time"
)

// SyslogHeader holds the result of Stage 1 syslog framing/header parsing.
type SyslogHeader struct {
	HasPRI    bool
	Facility  int
	Severity  int
	EventTime time.Time
	Hostname  string
	AppName   string
	Message   string
	Format    string // "rfc5424", "rfc3164", "plain"
}

const (
	defaultFacility = 1 // user-level messages
	defaultSeverity = 6 // informational
)

var monthMap = map[string]time.Month{
	"Jan": time.January,
	"Feb": time.February,
	"Mar": time.March,
	"Apr": time.April,
	"May": time.May,
	"Jun": time.June,
	"Jul": time.July,
	"Aug": time.August,
	"Sep": time.September,
	"Oct": time.October,
	"Nov": time.November,
	"Dec": time.December,
}

// ParseHeader parses RFC 5424, RFC 3164, or plain/missing-PRI syslog headers.
// It never returns an error or panics on malformed input.
func ParseHeader(raw string, receivedAt time.Time) SyslogHeader {
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}

	cleaned := strings.TrimRight(raw, "\r\n\x00")
	h := SyslogHeader{
		Facility:  defaultFacility,
		Severity:  defaultSeverity,
		EventTime: receivedAt.UTC(),
		Message:   cleaned,
		Format:    "plain",
	}

	if cleaned == "" {
		return h
	}

	rest := cleaned
	if pri, afterPRI, ok := parsePRI(cleaned); ok {
		h.HasPRI = true
		h.Facility = pri / 8
		h.Severity = pri % 8
		rest = afterPRI
	}

	// RFC 5424 requires <PRI>1 SP ...
	if h.HasPRI && len(rest) >= 2 && rest[0] == '1' && rest[1] == ' ' {
		if parsed, ok := parseRFC5424(rest[2:], h.Facility, h.Severity, receivedAt); ok {
			return parsed
		}
	}

	// RFC 3164: <PRI>Mmm dd hh:mm:ss HOST MSG (or even missing PRI if timestamp matches cleanly)
	if parsed, ok := parseRFC3164(rest, h.HasPRI, h.Facility, h.Severity, receivedAt); ok {
		return parsed
	}

	// Plain / missing-PRI fallback (or <PRI> followed directly by payload like FortiGate)
	h.Message = rest
	return h
}

func parsePRI(s string) (pri int, rest string, ok bool) {
	if len(s) < 3 || s[0] != '<' {
		return 0, s, false
	}
	end := -1
	maxScan := len(s)
	if maxScan > 5 { // "<191>" is at most 5 bytes
		maxScan = 5
	}
	for i := 1; i < maxScan; i++ {
		if s[i] == '>' {
			end = i
			break
		}
		if s[i] < '0' || s[i] > '9' {
			return 0, s, false
		}
	}
	if end <= 1 {
		return 0, s, false
	}
	v, err := strconv.Atoi(s[1:end])
	if err != nil || v < 0 || v > 191 {
		return 0, s, false
	}
	return v, s[end+1:], true
}

func parseRFC5424(s string, facility, severity int, receivedAt time.Time) (SyslogHeader, bool) {
	// Fields: TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID [SP SD [SP MSG]]
	tsStr, rest, ok := nextToken(s)
	if !ok {
		return SyslogHeader{}, false
	}
	host, rest, ok := nextToken(rest)
	if !ok {
		return SyslogHeader{}, false
	}
	app, rest, ok := nextToken(rest)
	if !ok {
		return SyslogHeader{}, false
	}
	_, rest, ok = nextToken(rest) // procid
	if !ok {
		return SyslogHeader{}, false
	}
	_, rest, ok = nextToken(rest) // msgid
	if !ok {
		return SyslogHeader{}, false
	}

	// Parse Structured Data if present
	msg := ""
	rest = strings.TrimLeft(rest, " ")
	if rest != "" {
		if rest[0] == '-' {
			if len(rest) == 1 {
				msg = ""
			} else if rest[1] == ' ' {
				msg = rest[2:]
			} else {
				// Invalid SD; keep everything as message
				msg = rest
			}
		} else if rest[0] == '[' {
			afterSD, sdOK := skipStructuredData(rest)
			if sdOK {
				msg = afterSD
			} else {
				msg = rest
			}
		} else {
			msg = rest
		}
	}

	// Strip optional UTF-8 BOM before MSG
	msg = strings.TrimPrefix(msg, "\xEF\xBB\xBF")

	evTime := receivedAt.UTC()
	if tsStr != "-" {
		if t, err := parseISO8601(tsStr); err == nil {
			evTime = t.UTC()
		}
	}

	if host == "-" {
		host = ""
	}
	if app == "-" {
		app = ""
	}

	return SyslogHeader{
		HasPRI:    true,
		Facility:  facility,
		Severity:  severity,
		EventTime: evTime,
		Hostname:  host,
		AppName:   app,
		Message:   msg,
		Format:    "rfc5424",
	}, true
}

func skipStructuredData(s string) (string, bool) {
	i := 0
	n := len(s)
	for i < n && s[i] == '[' {
		i++ // consume '['
		inQuotes := false
		closed := false
		for i < n {
			ch := s[i]
			if inQuotes {
				if ch == '\\' && i+1 < n {
					i += 2
					continue
				}
				if ch == '"' {
					inQuotes = false
				}
			} else {
				if ch == '"' {
					inQuotes = true
				} else if ch == ']' {
					i++ // consume ']'
					closed = true
					break
				}
			}
			i++
		}
		if !closed {
			return "", false
		}
	}
	if i < n && s[i] == ' ' {
		return s[i+1:], true
	}
	return s[i:], true
}

func parseRFC3164(s string, hasPRI bool, facility, severity int, receivedAt time.Time) (SyslogHeader, bool) {
	// Minimum format: "Jan  5 08:01:02" or "Jan 5 08:01:02" (14-15 chars)
	if len(s) < 14 {
		return SyslogHeader{}, false
	}
	mon, ok := monthMap[s[0:3]]
	if !ok || s[3] != ' ' {
		return SyslogHeader{}, false
	}

	idx := 4
	if idx < len(s) && s[idx] == ' ' {
		idx++ // single-digit day padded with extra space
	}
	dayStart := idx
	for idx < len(s) && idx-dayStart < 2 && s[idx] >= '0' && s[idx] <= '9' {
		idx++
	}
	if idx == dayStart || idx >= len(s) || s[idx] != ' ' {
		return SyslogHeader{}, false
	}
	day, err := strconv.Atoi(s[dayStart:idx])
	if err != nil || day < 1 || day > 31 {
		return SyslogHeader{}, false
	}
	idx++ // skip space before HH:MM:SS

	if idx+8 > len(s) || s[idx+2] != ':' || s[idx+5] != ':' {
		return SyslogHeader{}, false
	}
	hour, err1 := strconv.Atoi(s[idx : idx+2])
	min, err2 := strconv.Atoi(s[idx+3 : idx+5])
	sec, err3 := strconv.Atoi(s[idx+6 : idx+8])
	if err1 != nil || err2 != nil || err3 != nil ||
		hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60 {
		return SyslogHeader{}, false
	}
	idx += 8

	// Compute year with Dec->Jan rollover guard relative to receivedAt.
	loc := receivedAt.Location()
	if loc == nil {
		loc = time.UTC
	}
	ref := receivedAt.In(loc)
	year := ref.Year()
	if ref.Month() == time.January && mon == time.December {
		year--
	} else if ref.Month() == time.December && mon == time.January {
		year++
	}
	evTime := time.Date(year, mon, day, hour, min, sec, 0, loc).UTC()

	rest := ""
	if idx < len(s) {
		if s[idx] != ' ' {
			return SyslogHeader{}, false
		}
		rest = s[idx+1:]
	}

	host := ""
	app := ""
	msg := rest
	if rest != "" {
		first, afterFirst, hasToken := nextToken(rest)
		if hasToken && looksLikeHostname(first) && afterFirst != "" {
			host = first
			msg = afterFirst
		}
		if tag, afterTag, ok := extractRFC3164Tag(msg); ok {
			app = tag
			msg = afterTag
		}
	}

	return SyslogHeader{
		HasPRI:    hasPRI,
		Facility:  facility,
		Severity:  severity,
		EventTime: evTime,
		Hostname:  host,
		AppName:   app,
		Message:   msg,
		Format:    "rfc3164",
	}, true
}

func nextToken(s string) (token, rest string, ok bool) {
	if s == "" {
		return "", "", false
	}
	sp := strings.IndexByte(s, ' ')
	if sp < 0 {
		return s, "", true
	}
	return s[:sp], s[sp+1:], true
}

func looksLikeHostname(tok string) bool {
	if tok == "" || len(tok) > 255 {
		return false
	}
	if strings.ContainsAny(tok, "=%[]") {
		return false
	}
	if strings.HasSuffix(tok, ":") {
		return false
	}
	return true
}

func extractRFC3164Tag(msg string) (tag, rest string, ok bool) {
	// Never strip structured payload prefixes like CEF:0|... or LEEF:1.0|...
	if strings.HasPrefix(msg, "CEF:") || strings.HasPrefix(msg, "LEEF:") {
		return "", msg, false
	}
	// Match simple "appname[123]: rest" or "appname: rest"
	colon := strings.IndexByte(msg, ':')
	if colon <= 0 || colon > 48 {
		return "", msg, false
	}
	candidate := msg[:colon]
	if strings.ContainsAny(candidate, " =%\t") {
		return "", msg, false
	}
	if br := strings.IndexByte(candidate, '['); br >= 0 {
		if !strings.HasSuffix(candidate, "]") || br == 0 {
			return "", msg, false
		}
		pid := candidate[br+1 : len(candidate)-1]
		if pid == "" {
			return "", msg, false
		}
		for i := 0; i < len(pid); i++ {
			if pid[i] < '0' || pid[i] > '9' {
				return "", msg, false
			}
		}
		candidate = candidate[:br]
	}
	if candidate == "" {
		return "", msg, false
	}
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/'
		if !isValid {
			return "", msg, false
		}
	}
	after := msg[colon+1:]
	if len(after) > 0 && after[0] == ' ' {
		after = after[1:]
	}
	return candidate, after, true
}

func parseISO8601(s string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, &time.ParseError{Value: s}
}
