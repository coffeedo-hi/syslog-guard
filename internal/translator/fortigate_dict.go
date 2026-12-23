package translator

import (
	"fmt"
	"strings"

	"syslog-guard/internal/model"
)

func translateFortiGate(ev *model.SyslogEvent) {
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	logType := strings.ToLower(strings.TrimSpace(ev.LogType))
	subtype := strings.ToLower(strings.TrimSpace(ev.LogSubtype))
	level := strings.ToLower(extraStr(ev, "level"))
	crLevel := strings.ToLower(extraStr(ev, "crlevel"))

	attack := extraStr(ev, "attack")
	virus := extraStr(ev, "virus")
	url := extraStr(ev, "url")
	hostname := extraStr(ev, "hostname")
	msg := extraStr(ev, "msg")
	reason := extraStr(ev, "reason")
	user := strings.TrimSpace(ev.UserName)
	src := strings.TrimSpace(ev.SrcIP)
	if src == "" {
		src = extraStr(ev, "remip")
	}
	dst := formatEndpoint(ev.DstIP, ev.DstPort)
	policy := strings.TrimSpace(ev.PolicyID)

	// 1. IPS / attack detection (highest priority)
	if attack != "" || subtype == "ips" {
		ev.RiskLevelZH = model.RiskDanger
		ev.CategoryZH = model.CatSecurityBlock
		if crLevel == "low" && action == "detected" {
			ev.RiskLevelZH = model.RiskWarning
		}
		target := ""
		if src != "" && dst != "" {
			target = fmt.Sprintf("（%s -> %s）", src, dst)
		} else if src != "" {
			target = fmt.Sprintf("（來源 %s）", src)
		}
		if attack != "" {
			ev.SummaryZH = fmt.Sprintf("防火牆偵測到入侵攻擊：%s%s", attack, target)
		} else {
			ev.SummaryZH = fmt.Sprintf("防火牆觸發入侵防禦事件%s", target)
		}
		return
	}

	// 2. Antivirus / Malware
	if virus != "" || subtype == "virus" {
		ev.RiskLevelZH = model.RiskDanger
		ev.CategoryZH = model.CatSecurityBlock
		target := ""
		if src != "" && dst != "" {
			target = fmt.Sprintf("（%s -> %s）", src, dst)
		} else if src != "" {
			target = fmt.Sprintf("（來源 %s）", src)
		}
		if virus != "" {
			ev.SummaryZH = fmt.Sprintf("防火牆偵測並攔截惡意程式：%s%s", virus, target)
		} else {
			ev.SummaryZH = fmt.Sprintf("防火牆觸發防毒攔截事件%s", target)
		}
		return
	}

	// 3. WebFilter events
	if subtype == "webfilter" {
		site := hostname
		if site == "" {
			site = url
		}
		switch action {
		case "blocked", "block", "deny", "drop", "dropped":
			ev.RiskLevelZH = model.RiskNotice
			if crLevel == "high" || crLevel == "critical" {
				ev.RiskLevelZH = model.RiskDanger
			} else if crLevel == "medium" || level == "warning" {
				ev.RiskLevelZH = model.RiskWarning
			}
			ev.CategoryZH = model.CatSecurityBlock
			ev.SummaryZH = buildWebFilterSummary("防火牆網站過濾攔截存取", user, src, site)
		case "warning", "monitor":
			ev.RiskLevelZH = model.RiskNotice
			ev.CategoryZH = model.CatSecurityBlock
			ev.SummaryZH = buildWebFilterSummary("防火牆網站過濾發出存取提醒", user, src, site)
		default:
			ev.RiskLevelZH = model.RiskNormal
			ev.CategoryZH = model.CatNetwork
			ev.SummaryZH = buildWebFilterSummary("防火牆網站過濾紀錄", user, src, site)
		}
		return
	}

	// 4. VPN / Admin login actions
	switch action {
	case "ssl-login-fail":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = buildLoginSummary("SSL VPN 登入失敗", user, src, reason)
		return
	case "ipsec-login-fail":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = buildLoginSummary("IPsec VPN 登入失敗", user, src, reason)
		return
	case "login-fail", "login_fail", "failed":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		label := "防火牆登入失敗"
		if subtype == "vpn" {
			label = "VPN 登入失敗"
		} else if subtype == "system" {
			label = "防火牆管理介面登入失敗"
		}
		ev.SummaryZH = buildLoginSummary(label, user, src, reason)
		return
	case "ssl-login-ok", "tunnel-up":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatLogin
		label := "SSL VPN 登入成功"
		if action == "tunnel-up" {
			label = "VPN 連線已建立"
		}
		ev.SummaryZH = buildLoginSummary(label, user, src, "")
		return
	case "tunnel-down":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatNetwork
		ev.SummaryZH = buildLoginSummary("VPN 連線已中斷", user, src, reason)
		return
	case "login":
		if strings.Contains(strings.ToLower(msg), "failed") || level == "alert" || level == "error" || level == "critical" {
			ev.RiskLevelZH = model.RiskWarning
			ev.CategoryZH = model.CatLogin
			ev.SummaryZH = buildLoginSummary("防火牆管理介面登入失敗", user, src, reason)
		} else {
			ev.RiskLevelZH = model.RiskNormal
			ev.CategoryZH = model.CatLogin
			ev.SummaryZH = buildLoginSummary("防火牆管理介面登入成功", user, src, "")
		}
		return
	case "logout":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = buildLoginSummary("防火牆帳號登出", user, src, "")
		return
	}

	// 5. System / config changes
	if logType == "event" && subtype == "system" {
		lowerMsg := strings.ToLower(msg)
		if isConfigChangeAction(action) || strings.Contains(lowerMsg, "config") || strings.Contains(lowerMsg, "edit ") || strings.Contains(lowerMsg, "changed") {
			ev.RiskLevelZH = model.RiskNotice
			ev.CategoryZH = model.CatDeviceStatus
			ev.SummaryZH = buildConfigSummary(user, src, msg, action)
			return
		}
		ev.RiskLevelZH = fortiLevelToRisk(level, ev.Severity)
		ev.CategoryZH = model.CatDeviceStatus
		if msg != "" {
			ev.SummaryZH = fmt.Sprintf("防火牆系統事件：%s", truncateRunes(msg, 120))
		} else if action != "" {
			ev.SummaryZH = fmt.Sprintf("防火牆系統事件（動作：%s）", action)
		} else {
			ev.SummaryZH = "收到防火牆系統事件"
		}
		return
	}

	// 6. Traffic / firewall policy actions
	switch action {
	case "deny", "block", "blocked", "drop", "dropped":
		ev.RiskLevelZH = model.RiskNotice
		if crLevel == "critical" || crLevel == "high" {
			ev.RiskLevelZH = model.RiskDanger
		} else if crLevel == "medium" || level == "warning" || level == "error" || level == "critical" {
			ev.RiskLevelZH = model.RiskWarning
		}
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildTrafficSummary("防火牆攔截連線", src, dst, policy)
		return
	case "reset", "server-rst", "client-rst":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatNetwork
		ev.SummaryZH = buildTrafficSummary("防火牆重設連線", src, dst, policy)
		return
	case "accept":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatNetwork
		ev.SummaryZH = buildTrafficSummary("防火牆放行連線", src, dst, policy)
		return
	case "close", "timeout":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatNetwork
		label := "防火牆連線已結束"
		if action == "timeout" {
			label = "防火牆連線逾時結束"
		}
		ev.SummaryZH = buildTrafficSummary(label, src, dst, policy)
		return
	}

	// 7. Generic FortiGate fallback
	ev.RiskLevelZH = fortiLevelToRisk(level, ev.Severity)
	if crLevel == "critical" || crLevel == "high" {
		ev.RiskLevelZH = model.RiskDanger
	} else if crLevel == "medium" && ev.RiskLevelZH == model.RiskNormal {
		ev.RiskLevelZH = model.RiskWarning
	}

	switch logType {
	case "utm":
		ev.CategoryZH = model.CatSecurityBlock
	case "traffic":
		ev.CategoryZH = model.CatNetwork
	case "event":
		if subtype == "vpn" || subtype == "user" {
			ev.CategoryZH = model.CatLogin
		} else {
			ev.CategoryZH = model.CatDeviceStatus
		}
	default:
		ev.CategoryZH = model.CatOther
	}

	if ev.ParseError {
		ev.SummaryZH = "防火牆日誌格式異常，已保留原始內容與已解析欄位"
		if ev.RiskLevelZH == model.RiskNormal {
			ev.RiskLevelZH = model.RiskNotice
		}
		return
	}

	switch {
	case msg != "":
		ev.SummaryZH = fmt.Sprintf("防火牆事件：%s", truncateRunes(msg, 120))
	case src != "" && dst != "":
		ev.SummaryZH = buildTrafficSummary("防火牆紀錄連線", src, dst, policy)
	case action != "":
		ev.SummaryZH = fmt.Sprintf("防火牆事件（動作：%s）", action)
	default:
		ev.SummaryZH = "收到防火牆日誌事件"
	}
}

func isConfigChangeAction(action string) bool {
	switch action {
	case "edit", "add", "delete", "del", "set", "unset", "rename", "move", "config-change", "cfg_changed":
		return true
	default:
		return strings.Contains(action, "config")
	}
}

func fortiLevelToRisk(level string, sev int) string {
	switch level {
	case "emergency", "alert", "critical":
		return model.RiskDanger
	case "error":
		return model.RiskWarning
	case "warning":
		return model.RiskNotice
	case "notice", "information", "info", "debug":
		return model.RiskNormal
	default:
		return severityToRiskZH(sev)
	}
}

func buildTrafficSummary(prefix, src, dst, policy string) string {
	var b strings.Builder
	b.WriteString(prefix)
	switch {
	case src != "" && dst != "":
		fmt.Fprintf(&b, "：%s 嘗試存取 %s", src, dst)
	case src != "":
		fmt.Fprintf(&b, "：來源 %s", src)
	case dst != "":
		fmt.Fprintf(&b, "：目的 %s", dst)
	}
	if policy != "" {
		fmt.Fprintf(&b, "（政策 #%s）", policy)
	}
	return b.String()
}

func buildLoginSummary(prefix, user, src, reason string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if user != "" {
		fmt.Fprintf(&b, "：帳號 %s", user)
	}
	if src != "" {
		fmt.Fprintf(&b, "（來源 %s）", src)
	}
	if reason != "" {
		fmt.Fprintf(&b, "，原因：%s", truncateRunes(reason, 60))
	}
	return b.String()
}

func buildWebFilterSummary(prefix, user, src, site string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if site != "" {
		fmt.Fprintf(&b, "：%s", truncateRunes(site, 80))
	}
	details := make([]string, 0, 2)
	if user != "" {
		details = append(details, "帳號 "+user)
	}
	if src != "" {
		details = append(details, "來源 "+src)
	}
	if len(details) > 0 {
		fmt.Fprintf(&b, "（%s）", strings.Join(details, "，"))
	}
	return b.String()
}

func buildConfigSummary(user, src, msg, action string) string {
	var b strings.Builder
	b.WriteString("防火牆設定變更")
	if user != "" {
		fmt.Fprintf(&b, "：管理員 %s", user)
	}
	if msg != "" {
		fmt.Fprintf(&b, " — %s", truncateRunes(msg, 100))
	} else if action != "" {
		fmt.Fprintf(&b, "（%s）", action)
	}
	if src != "" {
		fmt.Fprintf(&b, "（來源 %s）", src)
	}
	return b.String()
}
