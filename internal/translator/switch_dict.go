package translator

import (
	"fmt"
	"strings"

	"syslog-guard/internal/model"
)

func translateSwitch(ev *model.SyslogEvent) {
	brand := switchBrandLabel(ev.Vendor)
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	iface := strings.TrimSpace(ev.InterfaceName)
	user := strings.TrimSpace(ev.UserName)
	src := strings.TrimSpace(ev.SrcIP)
	vlan := extraStr(ev, "vlan")
	mac := extraStr(ev, "mac_address")
	poeWatt := extraStr(ev, "poe_watt")
	stpRole := extraStr(ev, "stp_role")
	msg := extraStr(ev, "msg")

	switch action {
	case "link_up":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatNetwork
		ev.SummaryZH = buildSwitchPortSummary(brand+" 連接埠已連線", iface, vlan, mac, "")
	case "link_down":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatNetwork
		ev.SummaryZH = buildSwitchPortSummary(brand+" 連接埠已斷線", iface, vlan, mac, "")
	case "loop_detected":
		ev.RiskLevelZH = model.RiskDanger
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildSwitchPortSummary(brand+" 偵測到網路迴圈", iface, vlan, mac, "")
	case "stp_change":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatNetwork
		extra := ""
		if stpRole != "" {
			extra = "角色：" + stpRole
		}
		ev.SummaryZH = buildSwitchPortSummary(brand+" 生成樹（STP）狀態變更", iface, vlan, "", extra)
	case "poe_fault":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatDeviceStatus
		extra := ""
		if poeWatt != "" {
			extra = "功率：" + poeWatt
		}
		ev.SummaryZH = buildSwitchPortSummary(brand+" PoE 供電異常", iface, "", "", extra)
	case "login_success":
		ev.RiskLevelZH = model.RiskNormal
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = buildSwitchLoginSummary(brand+" 管理介面登入成功", user, src)
	case "login_fail":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatLogin
		ev.SummaryZH = buildSwitchLoginSummary(brand+" 管理介面登入失敗", user, src)
	case "config_changed":
		ev.RiskLevelZH = model.RiskNotice
		ev.CategoryZH = model.CatDeviceStatus
		ev.SummaryZH = buildSwitchLoginSummary(brand+" 設定已變更", user, src)
	case "storm_control":
		ev.RiskLevelZH = model.RiskDanger
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildSwitchPortSummary(brand+" 觸發廣播風暴防護", iface, vlan, "", "")
	case "mac_flap":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildSwitchPortSummary(brand+" 偵測到 MAC 位址飄移", iface, vlan, mac, "")
	case "reboot":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatDeviceStatus
		if host := displayHost(ev); host != "" {
			ev.SummaryZH = fmt.Sprintf("%s 設備重新啟動（%s）", brand, host)
		} else {
			ev.SummaryZH = brand + " 設備重新啟動"
		}
	case "port_security":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildSwitchPortSummary(brand+" 觸發連接埠安全違規", iface, vlan, mac, "")
	case "dhcp_snooping":
		ev.RiskLevelZH = model.RiskWarning
		ev.CategoryZH = model.CatSecurityBlock
		ev.SummaryZH = buildSwitchPortSummary(brand+" 觸發 DHCP Snooping 攔截", iface, vlan, mac, "")
	default:
		ev.RiskLevelZH = severityToRiskZH(ev.Severity)
		ev.CategoryZH = model.CatDeviceStatus
		if msg != "" {
			ev.SummaryZH = fmt.Sprintf("%s 事件：%s", brand, truncateRunes(msg, 110))
		} else if iface != "" {
			ev.SummaryZH = buildSwitchPortSummary(brand+" 設備事件", iface, vlan, mac, "")
		} else {
			ev.SummaryZH = fmt.Sprintf("收到 %s 設備日誌事件", brand)
		}
	}
}

func switchBrandLabel(vendor string) string {
	switch vendor {
	case model.VendorZyXEL:
		return "ZyXEL"
	case model.VendorDLink:
		return "D-Link"
	case model.VendorAruba:
		return "Aruba"
	case model.VendorHPE:
		return "HPE"
	case model.VendorTPLink:
		return "TP-Link"
	default:
		return "交換器"
	}
}

func buildSwitchPortSummary(prefix, iface, vlan, mac, extra string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if iface != "" {
		fmt.Fprintf(&b, "：%s", iface)
	}
	details := make([]string, 0, 3)
	if vlan != "" {
		details = append(details, "VLAN "+vlan)
	}
	if mac != "" {
		details = append(details, "MAC "+mac)
	}
	if extra != "" {
		details = append(details, extra)
	}
	if len(details) > 0 {
		fmt.Fprintf(&b, "（%s）", strings.Join(details, "，"))
	}
	return b.String()
}

func buildSwitchLoginSummary(prefix, user, src string) string {
	var b strings.Builder
	b.WriteString(prefix)
	if user != "" {
		fmt.Fprintf(&b, "：帳號 %s", user)
	}
	if src != "" {
		fmt.Fprintf(&b, "（來源 %s）", src)
	}
	return b.String()
}
