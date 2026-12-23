package translator

import (
	"fmt"
	"strings"

	"syslog-guard/internal/model"
)

var windowsLogonTypeZH = map[string]string{
	"2":  "本機",
	"3":  "網路",
	"4":  "排程",
	"5":  "服務",
	"7":  "螢幕解鎖",
	"8":  "網路明文",
	"9":  "新認證",
	"10": "遠端桌面",
	"11": "快取登入",
}

var windowsSubStatusZH = map[string]string{
	"0xc000006a": "密碼輸入錯誤",
	"0xc0000064": "帳號不存在",
	"0xc0000234": "帳號已鎖定",
	"0xc0000072": "帳號已停用",
	"0xc000006f": "非允許登入時段",
	"0xc0000070": "非允許電腦",
	"0xc0000071": "密碼已過期",
	"0xc0000193": "帳號已過期",
	"0xc000006e": "帳號受限無法登入",
	"0xc000005e": "找不到可用的登入伺服器",
	"0xc000006d": "帳號或密碼錯誤",
	"0xc0000224": "下次登入必須變更密碼",
	"0xc000015b": "未取得此登入類型的權限",
}

var suspiciousProcessIndicators = []string{
	"powershell -enc",
	"powershell.exe -enc",
	"powershell -encodedcommand",
	"powershell.exe -encodedcommand",
	"-encodedcommand ",
	" -enc ",
	"mimikatz",
	"certutil",
	"vssadmin delete",
	"procdump",
	"sekurlsa",
	"invoke-expression",
	"iex(",
	"iex (",
	"bitsadmin /transfer",
	"mshta http",
	"regsvr32 /s /n /u /i:",
	"wmic process call create",
	"net user /add",
	"net localgroup administrators",
}

func translateWindows(ev *model.SyslogEvent) {
	eventID := strings.TrimSpace(ev.EventID)
	user := strings.TrimSpace(ev.UserName)
	if user == "" {
		user = extraStr(ev, "TargetUserName", "AccountName", "SubjectUserName")
	}
	subject := extraStr(ev, "SubjectUserName")
	src := strings.TrimSpace(ev.SrcIP)
	logonType := extraStr(ev, "LogonType")
	logonDesc := windowsLogonTypeZH[logonType]
	subStatus := strings.ToLower(extraStr(ev, "SubStatus"))
	status := strings.ToLower(extraStr(ev, "Status"))
	reasonZH := lookupWindowsFailureReason(subStatus, status, extraStr(ev, "FailureReason"))
	host := displayHost(ev)

	switch eventID {
	case "4624":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatLogin
		prefix := "Windows 登入成功"
		if logonDesc != "" {
			prefix = logonDesc + "登入成功"
		}
		ev.SummaryZH = formatWinLoginSummary(prefix, user, "", src, host)

	case "4625":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		prefix := "Windows 登入失敗"
		if logonDesc != "" {
			prefix = logonDesc + "登入失敗"
		}
		ev.SummaryZH = formatWinLoginSummary(prefix, user, reasonZH, src, host)

	case "4634":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatLogin
		if user != "" {
			ev.SummaryZH = fmt.Sprintf("帳號登出：%s%s", user, hostSuffix(host))
		} else {
			ev.SummaryZH = fmt.Sprintf("Windows 帳號登出%s", hostSuffix(host))
		}

	case "4648":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatLogin
		actor := subject
		if actor == "" {
			actor = user
		}
		target := extraStr(ev, "TargetServerName", "TargetUserName")
		var b strings.Builder
		b.WriteString("使用明確憑證登入或切換帳號")
		if actor != "" {
			fmt.Fprintf(&b, "：操作者 %s", actor)
		}
		if target != "" && target != actor {
			fmt.Fprintf(&b, "，目標 %s", target)
		}
		if src != "" {
			fmt.Fprintf(&b, "（來源 %s）", src)
		}
		ev.SummaryZH = b.String()

	case "4672":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatLogin
		if user != "" {
			ev.SummaryZH = fmt.Sprintf("指派系統管理員特殊權限：帳號 %s%s", user, hostSuffix(host))
		} else {
			ev.SummaryZH = fmt.Sprintf("指派系統管理員特殊權限%s", hostSuffix(host))
		}

	case "4720":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatAccountChange
		ev.SummaryZH = formatAccountChangeSummary("建立新帳號", user, subject, "")

	case "4726":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatAccountChange
		ev.SummaryZH = formatAccountChangeSummary("刪除帳號", user, subject, "")

	case "4732":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatAccountChange
		group := extraStr(ev, "TargetUserName", "GroupName")
		member := extraStr(ev, "MemberName", "MemberSid")
		if member == "" {
			member = user
		}
		ev.SummaryZH = formatAccountChangeSummary("將帳號加入本機群組", member, subject, group)

	case "4728", "4756":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatAccountChange
		group := extraStr(ev, "TargetUserName", "GroupName")
		member := extraStr(ev, "MemberName", "MemberSid")
		if member == "" {
			member = user
		}
		label := "將帳號加入全域群組"
		if eventID == "4756" {
			label = "將帳號加入萬用群組"
		}
		ev.SummaryZH = formatAccountChangeSummary(label, member, subject, group)

	case "4740":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatAccountChange
		workstation := extraStr(ev, "TargetDomainName", "WorkstationName")
		var b strings.Builder
		b.WriteString("帳號因多次錯誤被鎖定")
		if user != "" {
			fmt.Fprintf(&b, "：帳號 %s", user)
		}
		if workstation != "" {
			fmt.Fprintf(&b, "（來源裝置 %s）", workstation)
		} else if src != "" {
			fmt.Fprintf(&b, "（來源 %s）", src)
		}
		ev.SummaryZH = b.String()

	case "4688":
		proc := extraStr(ev, "NewProcessName", "ProcessName")
		cmd := extraStr(ev, "CommandLine")
		suspicious := isSuspiciousCommand(cmd, proc)
		if suspicious {
			ev.RiskLevelZH = model.RiskDanger
			ev.CategoryZH = model.CatSecurityBlock
			label := "偵測到可疑處理程序執行"
			if proc != "" {
				label += "：" + baseName(proc)
			}
			if user != "" {
				label += fmt.Sprintf("（帳號 %s）", user)
			}
			if cmd != "" {
				label += "，指令：" + truncateRunes(cmd, 90)
			}
			ev.SummaryZH = label
		} else {
			ev.RiskLevelZH = model.RiskNormal
			ev.CategoryZH = model.CatDeviceStatus
			label := "建立新處理程序"
			if proc != "" {
				label += "：" + baseName(proc)
			}
			if user != "" {
				label += fmt.Sprintf("（帳號 %s）", user)
			}
			ev.SummaryZH = label
		}

	case "4698":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatDeviceStatus
		taskName := extraStr(ev, "TaskName", "ObjectName")
		var b strings.Builder
		b.WriteString("建立排程工作")
		if taskName != "" {
			fmt.Fprintf(&b, "：%s", truncateRunes(taskName, 80))
		}
		if subject != "" {
			fmt.Fprintf(&b, "（操作者 %s）", subject)
		} else if user != "" {
			fmt.Fprintf(&b, "（帳號 %s）", user)
		}
		ev.SummaryZH = b.String()

	case "7045":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatDeviceStatus
		svc := extraStr(ev, "ServiceName")
		startType := extraStr(ev, "StartType")
		var b strings.Builder
		b.WriteString("安裝新系統服務")
		if svc != "" {
			fmt.Fprintf(&b, "：%s", truncateRunes(svc, 80))
		}
		if startType != "" {
			fmt.Fprintf(&b, "（啟動類型：%s）", startType)
		}
		ev.SummaryZH = b.String()

	case "1102":
		ev.RiskLevelZH = model.RiskDanger
		ev.CategoryZH = model.CatSecurityBlock
		if subject != "" || user != "" {
			who := subject
			if who == "" {
				who = user
			}
			ev.SummaryZH = fmt.Sprintf("稽核日誌遭清除：操作者 %s%s", who, hostSuffix(host))
		} else {
			ev.SummaryZH = fmt.Sprintf("Windows 稽核日誌遭清除%s", hostSuffix(host))
		}

	case "4768":
		if status != "" && status != "0x0" {
			ev.RiskLevelZH = model.RiskWarning
			ev.CategoryZH = model.CatLogin
			ev.SummaryZH = formatWinLoginSummary("Kerberos 驗證票證請求失敗", user, reasonZH, src, host)
		} else {
			ev.RiskLevelZH = model.RiskNormal
			ev.CategoryZH = model.CatLogin
			ev.SummaryZH = formatWinLoginSummary("Kerberos 驗證票證核發成功", user, "", src, host)
		}

	case "4771":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = formatWinLoginSummary("Kerberos 預先驗證失敗", user, reasonZH, src, host)

	default:
		ev.RiskLevelZH = windowsSeverityToRisk(ev)
		ev.CategoryZH = model.CatDeviceStatus
		msg := extraStr(ev, "Message", "msg")
		if ev.ParseError {
			ev.CategoryZH = model.CatOther
			ev.SummaryZH = "Windows 日誌無法完整解析（已保留原始內容）"
			if ev.RiskLevelZH == model.RiskNormal {
				ev.RiskLevelZH = model.RiskNotice
			}
			return
		}
		switch {
		case eventID != "" && msg != "":
			ev.SummaryZH = fmt.Sprintf("Windows 事件 #%s：%s", eventID, truncateRunes(msg, 110))
		case eventID != "":
			ev.SummaryZH = fmt.Sprintf("Windows 事件 #%s%s", eventID, hostSuffix(host))
		case msg != "":
			ev.SummaryZH = fmt.Sprintf("Windows 事件：%s", truncateRunes(msg, 110))
		default:
			ev.SummaryZH = fmt.Sprintf("收到 Windows 系統事件%s", hostSuffix(host))
		}
	}
}

func lookupWindowsFailureReason(subStatus, status, fallback string) string {
	if s, ok := windowsSubStatusZH[subStatus]; ok {
		return s
	}
	if s, ok := windowsSubStatusZH[status]; ok {
		return s
	}
	if fallback != "" && !strings.HasPrefix(fallback, "%%") {
		return truncateRunes(fallback, 40)
	}
	return ""
}

func formatWinLoginSummary(prefix, user, reason, src, host string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if user != "" || reason != "" {
		b.WriteString("：")
		if user != "" {
			fmt.Fprintf(&b, "帳號 %s", user)
		}
		if reason != "" {
			if user != "" {
				b.WriteString(" ")
			}
			b.WriteString(reason)
		}
	}
	if src != "" {
		fmt.Fprintf(&b, "（來源 %s）", src)
	} else if host != "" && user == "" {
		fmt.Fprintf(&b, "（主機 %s）", host)
	}
	return b.String()
}

func formatAccountChangeSummary(prefix, target, actor, group string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if target != "" {
		fmt.Fprintf(&b, "：帳號 %s", target)
	}
	if group != "" {
		fmt.Fprintf(&b, " -> 群組 %s", group)
	}
	if actor != "" && actor != target {
		fmt.Fprintf(&b, "（操作者 %s）", actor)
	}
	return b.String()
}

func isSuspiciousCommand(cmd, proc string) bool {
	combined := strings.ToLower(cmd + " " + proc)
	if strings.TrimSpace(combined) == "" {
		return false
	}
	for _, ind := range suspiciousProcessIndicators {
		if strings.Contains(combined, ind) {
			return true
		}
	}
	return false
}

func baseName(path string) string {
	path = strings.TrimSpace(path)
	if idx := strings.LastIndexAny(path, `\/`); idx >= 0 && idx+1 < len(path) {
		return path[idx+1:]
	}
	return path
}

func hostSuffix(host string) string {
	if host == "" {
		return ""
	}
	return fmt.Sprintf("（主機 %s）", host)
}

func windowsSeverityToRisk(ev *model.SyslogEvent) string {
	level := strings.ToLower(extraStr(ev, "Severity", "Level", "EventType"))
	switch level {
	case "critical":
		return model.RiskDanger
	case "error", "audit_failure", "failure":
		return model.RiskWarning
	case "warning", "warn":
		return model.RiskNotice
	case "info", "information", "audit_success", "verbose":
		return model.RiskNormal
	default:
		return severityToRiskZH(ev.Severity)
	}
}
