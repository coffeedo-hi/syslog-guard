package translator

import (
	"strings"
	"testing"

	"syslog-guard/internal/model"
)

func TestTranslateWindowsAll12EventIDs(t *testing.T) {
	tests := []struct {
		name     string
		ev       *model.SyslogEvent
		wantCat  string
		wantRisk string
		wantSub  string
	}{
		{
			name: "4624 RDP logon success",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4624", UserName: "alice", SrcIP: "10.0.0.5",
				ExtraFields: map[string]any{"LogonType": "10"},
			},
			wantCat: model.CatLogin, wantRisk: model.RiskNormal, wantSub: "遠端桌面登入成功",
		},
		{
			name: "4625 RDP wrong password",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4625", UserName: "administrator", SrcIP: "198.51.100.77",
				ExtraFields: map[string]any{"LogonType": "10", "SubStatus": "0xC000006A"},
			},
			wantCat: model.CatLogin, wantRisk: model.RiskWarning, wantSub: "密碼輸入錯誤",
		},
		{
			name: "4634 logoff",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4634", UserName: "alice",
			},
			wantCat: model.CatLogin, wantRisk: model.RiskNormal, wantSub: "登出",
		},
		{
			name: "4648 explicit creds",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4648", UserName: "svc", SrcIP: "10.0.0.9",
				ExtraFields: map[string]any{"SubjectUserName": "admin"},
			},
			wantCat: model.CatLogin, wantRisk: model.RiskNotice, wantSub: "明確憑證",
		},
		{
			name: "4672 special privileges",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4672", UserName: "admin",
			},
			wantCat: model.CatLogin, wantRisk: model.RiskNotice, wantSub: "管理員特殊權限",
		},
		{
			name: "4720 create account",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4720", UserName: "newuser",
				ExtraFields: map[string]any{"SubjectUserName": "admin"},
			},
			wantCat: model.CatAccountChange, wantRisk: model.RiskWarning, wantSub: "建立新帳號",
		},
		{
			name: "4726 delete account",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4726", UserName: "olduser",
			},
			wantCat: model.CatAccountChange, wantRisk: model.RiskWarning, wantSub: "刪除帳號",
		},
		{
			name: "4732 add to local group",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4732", UserName: "Administrators",
				ExtraFields: map[string]any{"MemberName": "eve", "TargetUserName": "Administrators"},
			},
			wantCat: model.CatAccountChange, wantRisk: model.RiskWarning, wantSub: "本機群組",
		},
		{
			name: "4740 account locked",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4740", UserName: "bob",
			},
			wantCat: model.CatAccountChange, wantRisk: model.RiskWarning, wantSub: "鎖定",
		},
		{
			name: "4688 normal process",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4688", UserName: "alice",
				ExtraFields: map[string]any{"NewProcessName": `C:\Windows\System32\notepad.exe`},
			},
			wantCat: model.CatDeviceStatus, wantRisk: model.RiskNormal, wantSub: "處理程序",
		},
		{
			name: "4688 suspicious mimikatz upgraded to danger",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4688", UserName: "admin",
				ExtraFields: map[string]any{"NewProcessName": `C:\temp\mimikatz.exe`, "CommandLine": "mimikatz.exe sekurlsa::logonpasswords"},
			},
			wantCat: model.CatSecurityBlock, wantRisk: model.RiskDanger, wantSub: "可疑處理程序",
		},
		{
			name: "4698 scheduled task",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "4698", ExtraFields: map[string]any{"TaskName": `\BackdoorTask`},
			},
			wantCat: model.CatDeviceStatus, wantRisk: model.RiskWarning, wantSub: "排程工作",
		},
		{
			name: "7045 install service",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "7045", ExtraFields: map[string]any{"ServiceName": "BadSvc"},
			},
			wantCat: model.CatDeviceStatus, wantRisk: model.RiskWarning, wantSub: "系統服務",
		},
		{
			name: "1102 audit log cleared",
			ev: &model.SyslogEvent{
				Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
				EventID: "1102", ExtraFields: map[string]any{"SubjectUserName": "attacker"},
			},
			wantCat: model.CatSecurityBlock, wantRisk: model.RiskDanger, wantSub: "稽核日誌遭清除",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Translate(tc.ev)
			if tc.ev.CategoryZH != tc.wantCat {
				t.Fatalf("got cat %q, want %q", tc.ev.CategoryZH, tc.wantCat)
			}
			if tc.ev.RiskLevelZH != tc.wantRisk {
				t.Fatalf("got risk %q, want %q", tc.ev.RiskLevelZH, tc.wantRisk)
			}
			if !strings.Contains(tc.ev.SummaryZH, tc.wantSub) {
				t.Fatalf("summary %q missing %q", tc.ev.SummaryZH, tc.wantSub)
			}
		})
	}
}

func TestTranslateWindowsSubStatusCodes(t *testing.T) {
	codes := map[string]string{
		"0xC000006A": "密碼輸入錯誤",
		"0xC0000064": "帳號不存在",
		"0xC0000234": "帳號已鎖定",
		"0xC0000072": "帳號已停用",
		"0xC000006F": "非允許登入時段",
		"0xC0000070": "非允許電腦",
		"0xC0000071": "密碼已過期",
		"0xC0000193": "帳號已過期",
	}
	for code, want := range codes {
		ev := &model.SyslogEvent{
			Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
			EventID: "4625", UserName: "u1", ExtraFields: map[string]any{"SubStatus": code},
		}
		Translate(ev)
		if !strings.Contains(ev.SummaryZH, want) {
			t.Fatalf("code %s: summary %q missing %q", code, ev.SummaryZH, want)
		}
	}
}

func TestTranslateFortiGateActions(t *testing.T) {
	tests := []struct {
		name     string
		ev       *model.SyslogEvent
		wantCat  string
		wantRisk string
	}{
		{"accept", &model.SyslogEvent{Product: model.ProductFortiGate, Action: "accept", SrcIP: "10.0.0.1", DstIP: "1.1.1.1", DstPort: 443}, model.CatNetwork, model.RiskNormal},
		{"deny", &model.SyslogEvent{Product: model.ProductFortiGate, Action: "deny", SrcIP: "198.51.100.12", DstIP: "10.0.0.5", DstPort: 445, PolicyID: "12"}, model.CatSecurityBlock, model.RiskNotice},
		{"ssl-login-fail", &model.SyslogEvent{Product: model.ProductFortiGate, Action: "ssl-login-fail", UserName: "bob", SrcIP: "203.0.113.8"}, model.CatLogin, model.RiskWarning},
		{"ssl-login-ok", &model.SyslogEvent{Product: model.ProductFortiGate, Action: "ssl-login-ok", UserName: "alice"}, model.CatLogin, model.RiskNormal},
		{"ips attack", &model.SyslogEvent{Product: model.ProductFortiGate, LogSubtype: "ips", ExtraFields: map[string]any{"attack": "SQL.Injection"}}, model.CatSecurityBlock, model.RiskDanger},
		{"virus", &model.SyslogEvent{Product: model.ProductFortiGate, LogSubtype: "virus", ExtraFields: map[string]any{"virus": "EICAR"}}, model.CatSecurityBlock, model.RiskDanger},
		{"config change", &model.SyslogEvent{Product: model.ProductFortiGate, LogType: "event", LogSubtype: "system", Action: "edit", UserName: "admin"}, model.CatDeviceStatus, model.RiskNotice},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Translate(tc.ev)
			if tc.ev.CategoryZH != tc.wantCat || tc.ev.RiskLevelZH != tc.wantRisk || tc.ev.SummaryZH == "" {
				t.Fatalf("got cat=%s risk=%s sum=%s", tc.ev.CategoryZH, tc.ev.RiskLevelZH, tc.ev.SummaryZH)
			}
		})
	}
}

func TestTranslateSwitchActions(t *testing.T) {
	tests := []struct {
		action   string
		wantCat  string
		wantRisk string
	}{
		{"link_up", model.CatNetwork, model.RiskNormal},
		{"link_down", model.CatNetwork, model.RiskNotice},
		{"loop_detected", model.CatSecurityBlock, model.RiskDanger},
		{"stp_change", model.CatNetwork, model.RiskNotice},
		{"poe_fault", model.CatDeviceStatus, model.RiskWarning},
		{"login_success", model.CatLogin, model.RiskNormal},
		{"login_fail", model.CatLogin, model.RiskWarning},
		{"config_changed", model.CatDeviceStatus, model.RiskNotice},
		{"storm_control", model.CatSecurityBlock, model.RiskDanger},
		{"mac_flap", model.CatSecurityBlock, model.RiskWarning},
		{"reboot", model.CatDeviceStatus, model.RiskWarning},
		{"port_security", model.CatSecurityBlock, model.RiskWarning},
		{"dhcp_snooping", model.CatSecurityBlock, model.RiskWarning},
	}
	for _, tc := range tests {
		ev := &model.SyslogEvent{
			Vendor: model.VendorZyXEL, Product: model.ProductSwitch,
			Action: tc.action, InterfaceName: "Port 5",
		}
		Translate(ev)
		if ev.CategoryZH != tc.wantCat || ev.RiskLevelZH != tc.wantRisk || !strings.Contains(ev.SummaryZH, "ZyXEL") {
			t.Fatalf("action %s: got cat=%s risk=%s sum=%s", tc.action, ev.CategoryZH, ev.RiskLevelZH, ev.SummaryZH)
		}
	}
}

func TestTranslateGenericFallback(t *testing.T) {
	ev := &model.SyslogEvent{ParseError: true, Severity: 6}
	Translate(ev)
	if !strings.Contains(ev.SummaryZH, "無法完整解析") || ev.CategoryZH != model.CatOther || ev.RiskLevelZH != model.RiskNormal {
		t.Fatalf("unexpected generic parse_error: %+v", ev)
	}

	evCrit := &model.SyslogEvent{Severity: 2}
	Translate(evCrit)
	if evCrit.RiskLevelZH != model.RiskDanger {
		t.Fatalf("expected danger for severity 2, got %s", evCrit.RiskLevelZH)
	}
}
