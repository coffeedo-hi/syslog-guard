package parser

import (
	"strings"

	"syslog-guard/internal/model"
)

// IsSwitch detects Taiwan enterprise commercial switch syslog messages
// (ZyXEL, D-Link, Aruba, HPE, TP-Link Omada, and generic commercial switches).
func IsSwitch(msg, hostname, appName string) bool {
	vendor := detectSwitchVendor(msg, hostname, appName)
	return vendor != ""
}

// ParseSwitch parses a switch syslog message into ev.
func ParseSwitch(ev *model.SyslogEvent, msg, hostname, appName string) bool {
	if ev == nil {
		return false
	}
	vendor := detectSwitchVendor(msg, hostname, appName)
	if vendor == "" {
		return false
	}

	ev.Vendor = vendor
	ev.Product = model.ProductSwitch
	if ev.ExtraFields == nil {
		ev.ExtraFields = make(map[string]any, 8)
	}
	ev.ExtraFields["msg"] = strings.TrimSpace(msg)

	// Extract switch model if present
	if m := extractSwitchModel(msg, hostname); m != "" {
		ev.ExtraFields["switch_model"] = m
	}

	// Extract mnemonic like %LINK-3-UPDOWN or %SYS-5-CONFIG_I
	if mnem := extractMnemonic(msg, appName); mnem != "" {
		ev.ExtraFields["mnemonic"] = mnem
	}

	// Extract port/interface name
	if iface := extractSwitchInterface(msg); iface != "" {
		ev.InterfaceName = iface
	}

	// Extract VLAN ID
	if vlan := extractTokenAfterKeyword(msg, []string{"vlan ", "vlanid=", "vlan:"}); vlan != "" {
		digits := takeDigits(vlan)
		if digits != "" {
			ev.ExtraFields["vlan"] = digits
		}
	}

	// Extract MAC address
	if mac := extractMAC(msg); mac != "" {
		ev.ExtraFields["mac_address"] = mac
	}

	// Extract management IP
	if ip := extractIPv4(msg); ip != "" {
		ev.SrcIP = ip
	}

	// Extract admin username on login/config lines
	if user := extractSwitchUser(msg); user != "" {
		ev.UserName = user
	}

	// Extract PoE wattage if present
	if watt := extractPoEWatt(msg); watt != "" {
		ev.ExtraFields["poe_watt"] = watt
	}

	// Normalize action & supplementary port_status / stp_role
	action, portStatus, stpRole := classifySwitchAction(strings.ToLower(msg + " " + appName))
	ev.Action = action
	if portStatus != "" {
		ev.ExtraFields["port_status"] = portStatus
	}
	if stpRole != "" {
		ev.ExtraFields["stp_role"] = stpRole
	}

	return true
}

func detectSwitchVendor(msg, hostname, appName string) string {
	combined := strings.ToLower(hostname + " " + appName + " " + msg)

	// ZyXEL
	if containsAny(combined, "zyxel", "gs1900", "gs1920", "gs2210", "gs2220", "xs1930", "xs3800", "xgs1930", "xgs2210", "xgs2220", "xgs4600") {
		return model.VendorZyXEL
	}

	// D-Link
	if containsAny(combined, "d-link", "dlink", "dgs-", "des-", "dxs-", "dms-") {
		return model.VendorDLink
	}

	// Aruba (check before HPE because some Aruba switches say "Aruba" + "HP")
	if containsAny(combined, "aruba", "aos-cx", "aos-s", "arubaos") {
		return model.VendorAruba
	}

	// HPE / ProCurve / Comware
	if containsAny(combined, "hpe", "procurve", "comware", "officeconnect", "hp 1920", "hp 1950", "hp 2530", "hp 2920", "hp 5130", "hp 5900") {
		return model.VendorHPE
	}

	// TP-Link Omada
	if containsAny(combined, "tp-link", "tplink", "omada", "tl-sg", "tl-sx", "sg3428", "sg2210", "sg2008") {
		return model.VendorTPLink
	}

	// Generic commercial switch indicators
	if containsAny(combined,
		"%link-", "%lineproto-", "%spantree-", "%loopguard-", "%storm",
		"%sec-", "%port_security-", "%dhcp_snoop", "%sys-5-config", "%mac-",
		"port link", "loopback detect", "loop detected", "loop-detect",
		"storm control", "storm-control", "mac flap", "mac-flap", "mac flapping",
		"dhcp snooping", "dhcp_snooping", "port security", "port-security",
		"spanning tree", "spanning-tree", "link up", "link down",
	) {
		return model.VendorGenericSwitch
	}

	if hasWord(combined, "switch") || hasWord(combined, "poe") || hasWord(combined, "stp") {
		return model.VendorGenericSwitch
	}

	return ""
}

func classifySwitchAction(lower string) (action, portStatus, stpRole string) {
	switch {
	case containsAny(lower, "loop detected", "loopback", "loop-detect", "loop_detect", "loop guard", "loopguard", "bpdu loop"):
		return "loop_detected", "err-disabled", ""

	case containsAny(lower, "storm control", "storm-control", "storm_control", "broadcast storm", "multicast storm", "storm limit"):
		return "storm_control", "", ""

	case containsAny(lower, "mac flap", "mac-flap", "mac_flap", "mac flapping", "flapping between", "station move"):
		return "mac_flap", "", ""

	case containsAny(lower, "dhcp snooping", "dhcp_snooping", "dhcp-snooping", "untrusted port", "rogue dhcp"):
		return "dhcp_snooping", "", ""

	case containsAny(lower, "port security", "port-security", "port_security", "psecure-violation", "mac violation", "violation on port"):
		return "port_security", "", ""

	case containsAny(lower, "poe") && containsAny(lower, "fault", "overload", "deny", "denied", "fail", "error", "short", "power limit", "exceed"):
		return "poe_fault", "fault", ""

	case containsAny(lower, "login fail", "login failed", "authentication fail", "authentication failed", "invalid password", "failed to login", "login_fail", "bad password"):
		return "login_fail", "", ""

	case containsAny(lower, "login success", "login succeeded", "logged in", "login ok", "login_ok", "user login", "admin login", "successfully logged"):
		return "login_success", "", ""

	case containsAny(lower, "config changed", "configuration changed", "config_i", "running-config", "startup-config", "saved config", "config modified", "changed config", "configuration saved"):
		return "config_changed", "", ""

	case containsAny(lower, "reboot", "restarted", "cold start", "warm start", "system restart", "reloading"):
		return "reboot", "", ""

	case containsAny(lower, "stp", "spantree", "spanning tree", "spanning-tree", "rstp", "mstp"):
		role := ""
		switch {
		case strings.Contains(lower, "forwarding"):
			role = "forwarding"
		case strings.Contains(lower, "blocking"):
			role = "blocking"
		case strings.Contains(lower, "root"):
			role = "root"
		case strings.Contains(lower, "designated"):
			role = "designated"
		case strings.Contains(lower, "alternate"):
			role = "alternate"
		}
		return "stp_change", "", role

	case containsAny(lower, "changed state to down", "link down", "link-down", "link_down", "is down", "offline"):
		return "link_down", "down", ""

	case containsAny(lower, "changed state to up", "link up", "link-up", "link_up", "is up", "online"):
		return "link_up", "up", ""

	default:
		return "", "", ""
	}
}

func extractSwitchInterface(msg string) string {
	lower := strings.ToLower(msg)
	prefixes := []string{"gigabitethernet", "tengigabitethernet", "fastethernet", "ethernet", "gi", "ge", "te", "fa", "eth", "port ", "interface "}
	for _, p := range prefixes {
		idx := 0
		for {
			pos := strings.Index(lower[idx:], p)
			if pos < 0 {
				break
			}
			pos += idx
			// Ensure boundary before prefix
			if pos > 0 && isAlphaNum(lower[pos-1]) {
				idx = pos + len(p)
				continue
			}
			after := pos + len(p)
			if after >= len(msg) {
				break
			}
			if p == "port " || p == "interface " {
				tok := takeInterfaceToken(msg[after:])
				if tok != "" && hasDigit(tok) {
					if p == "port " && !strings.ContainsRune(tok, '/') {
						return "Port " + tok
					}
					return tok
				}
			} else {
				// Must start with digit right after gi/eth/ge/te/fa/ethernet
				if msg[after] >= '0' && msg[after] <= '9' {
					tok := takeInterfaceToken(msg[after:])
					if tok != "" {
						return msg[pos:after] + tok
					}
				}
			}
			idx = pos + len(p)
		}
	}

	// Fallback for Aruba/HPE numeric slot/module/port like "1/1/12"
	for i := 0; i < len(msg); i++ {
		if msg[i] >= '0' && msg[i] <= '9' {
			if i > 0 && isAlphaNum(msg[i-1]) {
				continue
			}
			tok := takeInterfaceToken(msg[i:])
			if strings.Count(tok, "/") >= 2 {
				return tok
			}
		}
	}

	return ""
}

func takeInterfaceToken(s string) string {
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			end++
		} else {
			break
		}
	}
	return strings.TrimRight(s[:end], ".,;:")
}

func extractMnemonic(msg, appName string) string {
	for _, s := range []string{msg, appName} {
		idx := strings.IndexByte(s, '%')
		if idx < 0 {
			continue
		}
		end := idx + 1
		for end < len(s) {
			c := s[end]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				end++
			} else {
				break
			}
		}
		mnem := s[idx:end]
		if len(mnem) >= 5 && strings.ContainsRune(mnem, '-') {
			return mnem
		}
	}
	return ""
}

func extractSwitchModel(msg, hostname string) string {
	prefixes := []string{"GS1900", "GS1920", "GS2210", "GS2220", "XGS1930", "XGS2210", "XGS2220", "XGS4600",
		"XS1930", "XS3800", "DGS-", "DES-", "DXS-", "DMS-", "TL-SG", "TL-SX", "SG3428", "SG2210", "SG2008"}
	for _, src := range []string{msg, hostname} {
		upper := strings.ToUpper(src)
		for _, p := range prefixes {
			if idx := strings.Index(upper, p); idx >= 0 {
				end := idx + len(p)
				for end < len(src) {
					c := src[end]
					if isAlphaNum(c) || c == '-' || c == '+' {
						end++
					} else {
						break
					}
				}
				return src[idx:end]
			}
		}
	}
	return ""
}

func extractSwitchUser(msg string) string {
	lower := strings.ToLower(msg)
	markers := []string{"username ", "username:", "user ", "user:", "user=", "admin ", "account "}
	for _, m := range markers {
		idx := strings.Index(lower, m)
		if idx < 0 {
			continue
		}
		if idx > 0 && isAlphaNum(lower[idx-1]) {
			continue
		}
		rest := strings.TrimLeft(msg[idx+len(m):], " \t'\"")
		tok := takeUserToken(rest)
		if tok == "" {
			continue
		}
		lt := strings.ToLower(tok)
		if lt == "from" || lt == "failed" || lt == "login" || lt == "logged" || lt == "successfully" {
			continue
		}
		return tok
	}
	return ""
}

func takeUserToken(s string) string {
	end := 0
	for end < len(s) {
		c := s[end]
		if isAlphaNum(c) || c == '_' || c == '-' || c == '.' || c == '@' {
			end++
		} else {
			break
		}
	}
	return strings.TrimRight(s[:end], ".,;:'\"")
}

func extractPoEWatt(msg string) string {
	lower := strings.ToLower(msg)
	for i := 0; i < len(lower); i++ {
		if lower[i] == 'w' && i > 0 && (lower[i-1] >= '0' && lower[i-1] <= '9') {
			if i+1 < len(lower) && isAlphaNum(lower[i+1]) {
				continue
			}
			start := i - 1
			for start > 0 && ((lower[start-1] >= '0' && lower[start-1] <= '9') || lower[start-1] == '.') {
				start--
			}
			return msg[start:i] + "W"
		}
	}
	return ""
}

func extractMAC(msg string) string {
	n := len(msg)
	for i := 0; i+17 <= n; i++ {
		if i > 0 && isHex(msg[i-1]) {
			continue
		}
		sep := msg[i+2]
		if sep != ':' && sep != '-' {
			continue
		}
		if isMACColon(msg[i:i+17], sep) {
			return strings.ToLower(msg[i : i+17])
		}
	}
	// Cisco/switch dotted format xxxx.xxxx.xxxx
	for i := 0; i+14 <= n; i++ {
		if i > 0 && isHex(msg[i-1]) {
			continue
		}
		if msg[i+4] == '.' && msg[i+9] == '.' &&
			allHex(msg[i:i+4]) && allHex(msg[i+5:i+9]) && allHex(msg[i+10:i+14]) {
			return strings.ToLower(msg[i : i+14])
		}
	}
	return ""
}

func isMACColon(s string, sep byte) bool {
	if len(s) != 17 {
		return false
	}
	for i := 0; i < 17; i++ {
		if i%3 == 2 {
			if s[i] != sep {
				return false
			}
		} else if !isHex(s[i]) {
			return false
		}
	}
	return true
}

func extractIPv4(msg string) string {
	n := len(msg)
	for i := 0; i < n; i++ {
		if msg[i] < '0' || msg[i] > '9' {
			continue
		}
		if i > 0 && (isAlphaNum(msg[i-1]) || msg[i-1] == '.') {
			continue
		}
		end := i
		for end < n && ((msg[end] >= '0' && msg[end] <= '9') || msg[end] == '.') {
			end++
		}
		cand := strings.TrimRight(msg[i:end], ".")
		if isValidIPv4(cand) {
			return cand
		}
		i = end
	}
	return ""
}

func isValidIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		v := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			v = v*10 + int(p[i]-'0')
		}
		if v > 255 {
			return false
		}
	}
	return true
}

func extractTokenAfterKeyword(msg string, keywords []string) string {
	lower := strings.ToLower(msg)
	for _, kw := range keywords {
		if idx := strings.Index(lower, kw); idx >= 0 {
			return strings.TrimLeft(msg[idx+len(kw):], " \t")
		}
	}
	return ""
}

func takeDigits(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasWord(s, word string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], word)
		if pos < 0 {
			return false
		}
		pos += idx
		leftOK := pos == 0 || !isAlphaNum(s[pos-1])
		rightPos := pos + len(word)
		rightOK := rightPos >= len(s) || !isAlphaNum(s[rightPos])
		if leftOK && rightOK {
			return true
		}
		idx = pos + len(word)
	}
}

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return len(s) > 0
}
