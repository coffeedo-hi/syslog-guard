package web

import "strings"

// EscapeCSVCell neutralizes spreadsheet formula injection (CSV Injection) by
// prefixing dangerous leading characters with a single quote.
func EscapeCSVCell(s string) string {
	if s == "" {
		return s
	}
	if isCSVDangerousLead(s[0]) {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n\v\f")
	if trimmed != "" && isCSVDangerousLead(trimmed[0]) {
		return "'" + s
	}
	return s
}

func isCSVDangerousLead(b byte) bool {
	switch b {
	case '=', '+', '-', '@', '\t', '\r':
		return true
	default:
		return false
	}
}
