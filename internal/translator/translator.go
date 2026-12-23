package translator

import (
	"fmt"
	"strings"

	"syslog-guard/internal/model"
)

// Translate populates SummaryZH, RiskLevelZH, and CategoryZH on ev in natural
// Taiwan Traditional Chinese based on vendor/product metadata and parsed fields.
// It guarantees all three Chinese fields are always non-empty.
func Translate(ev *model.SyslogEvent) {
	if ev == nil {
		return
	}

	switch {
	case ev.Product == model.ProductFortiGate || ev.Vendor == model.VendorFortinet:
		translateFortiGate(ev)
	case ev.Product == model.ProductWindowsServer || ev.Vendor == model.VendorMicrosoft:
		translateWindows(ev)
	case ev.Product == model.ProductSwitch || isSwitchVendor(ev.Vendor):
		translateSwitch(ev)
	default:
		translateGeneric(ev)
	}

	// Safety guarantees: never leave ZH fields empty.
	if ev.RiskLevelZH == "" {
		ev.RiskLevelZH = severityToRiskZH(ev.Severity)
	}
	if ev.CategoryZH == "" {
		ev.CategoryZH = model.CatOther
	}
	if ev.SummaryZH == "" {
		if ev.ParseError {
			ev.SummaryZH = "無法完整解析的日誌（已保留原始內容）"
		} else {
			ev.SummaryZH = "收到系統日誌事件"
		}
	}
}

func isSwitchVendor(vendor string) bool {
	switch vendor {
	case model.VendorZyXEL, model.VendorDLink, model.VendorAruba,
		model.VendorHPE, model.VendorTPLink, model.VendorGenericSwitch:
		return true
	default:
		return false
	}
}

func translateGeneric(ev *model.SyslogEvent) {
	ev.RiskLevelZH = severityToRiskZH(ev.Severity)
	ev.CategoryZH = model.CatOther

	if ev.ParseError {
		if host := displayHost(ev); host != "" {
			ev.SummaryZH = fmt.Sprintf("來自 %s 的日誌無法完整解析（已保留原始內容）", host)
		} else {
			ev.SummaryZH = "無法完整解析的日誌（已保留原始內容）"
		}
		return
	}

	msg := strings.TrimSpace(extraStr(ev, "msg", "message"))
	if msg == "" {
		msg = strings.TrimSpace(ev.RawMessage)
	}
	msg = truncateRunes(msg, 120)

	host := displayHost(ev)
	switch {
	case host != "" && msg != "":
		ev.SummaryZH = fmt.Sprintf("來自 %s 的系統日誌：%s", host, msg)
	case msg != "":
		ev.SummaryZH = fmt.Sprintf("系統日誌：%s", msg)
	case host != "":
		ev.SummaryZH = fmt.Sprintf("收到來自 %s 的系統日誌事件", host)
	default:
		ev.SummaryZH = "收到系統日誌事件"
	}
}

// severityToRiskZH maps RFC 5424/3164 severity (0=Emergency .. 7=Debug) to RiskLevelZH.
func severityToRiskZH(severity int) string {
	switch {
	case severity <= 2: // Emergency, Alert, Critical
		return model.RiskDanger
	case severity == 3: // Error
		return model.RiskWarning
	case severity == 4: // Warning
		return model.RiskNotice
	default: // Notice, Informational, Debug
		return model.RiskNormal
	}
}

func extraStr(ev *model.SyslogEvent, keys ...string) string {
	if ev == nil || len(ev.ExtraFields) == 0 {
		return ""
	}
	for _, k := range keys {
		v, ok := ev.ExtraFields[k]
		if !ok || v == nil {
			continue
		}
		switch s := v.(type) {
		case string:
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		default:
			formatted := strings.TrimSpace(fmt.Sprintf("%v", v))
			if formatted != "" && formatted != "<nil>" {
				return formatted
			}
		}
	}
	return ""
}

func displayHost(ev *model.SyslogEvent) string {
	if ev == nil {
		return ""
	}
	if h := strings.TrimSpace(ev.SourceHost); h != "" {
		return h
	}
	return strings.TrimSpace(ev.SourceIP)
}

func formatEndpoint(ip string, port int) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if port > 0 {
		return fmt.Sprintf("%s:%d", ip, port)
	}
	return ip
}

func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}
