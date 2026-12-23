package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func clearRules(t *testing.T, store *storage.Store) {
	t.Helper()
	ctx := context.Background()
	rules, err := store.Alerts.ListRules(ctx)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	for _, r := range rules {
		if err := store.Alerts.DeleteRule(ctx, r.ID); err != nil {
			t.Fatalf("delete rule %d: %v", r.ID, err)
		}
	}
}

func TestRiskLevelTriggerCooldownAndSuppressedCount(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	clearRules(t, store)

	rule := &model.AlertRule{
		Name:             "高危險測試告警",
		Enabled:          true,
		RuleType:         "risk_level",
		MatchRiskLevelZH: model.RiskDanger,
		GroupBy:          "source_ip",
		ThresholdCount:   1,
		WindowSec:        60,
		CooldownSec:      300,
	}
	if _, err := store.Alerts.CreateRule(ctx, rule); err != nil {
		t.Fatalf("create rule: %v", err)
	}

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	eng := NewEngine(config.AlertConfig{DefaultWebhookTemplate: "generic"}, config.SecretsConfig{}, store)
	eng.nowFunc = func() time.Time { return now }

	if err := eng.Start(ctx); err != nil {
		t.Fatalf("start engine: %v", err)
	}

	ev := &model.SyslogEvent{
		SourceIP:    "10.0.0.1",
		RiskLevelZH: model.RiskDanger,
		SummaryZH:   "偵測到惡意攻擊",
		EventTime:   model.FormatUTC(now),
	}

	// First event triggers immediately.
	eng.OnEvent(ev)

	// Next 3 events within cooldown are suppressed.
	for i := 1; i <= 3; i++ {
		now = now.Add(30 * time.Second)
		eng.OnEvent(ev)
	}

	// After cooldown expires, next event triggers and reports 3 suppressed events.
	now = now.Add(300 * time.Second)
	eng.OnEvent(ev)

	eng.Stop()

	history, err := store.Alerts.ListHistory(ctx, 20)
	if err != nil {
		t.Fatalf("list history: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("expected 2 alert history entries, got %d: %+v", len(history), history)
	}

	// Ordered newest first.
	latest := history[0]
	first := history[1]
	if first.SuppressedCount != 0 {
		t.Fatalf("expected first alert suppressed_count=0, got %d", first.SuppressedCount)
	}
	if latest.SuppressedCount != 3 {
		t.Fatalf("expected second alert suppressed_count=3, got %d", latest.SuppressedCount)
	}
	wantPhrase := "（冷卻期間已合併抑制 3 筆相似事件）"
	if !strings.Contains(latest.MessageZH, wantPhrase) {
		t.Fatalf("expected message to contain %q, got %q", wantPhrase, latest.MessageZH)
	}
}

func TestFrequencySlidingWindow(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	clearRules(t, store)

	rule := &model.AlertRule{
		Name:             "登入失敗頻率告警",
		Enabled:          true,
		RuleType:         "frequency",
		MatchCategoryZH:  model.CatLogin,
		MatchRiskLevelZH: model.RiskWarning,
		GroupBy:          "src_ip",
		ThresholdCount:   3,
		WindowSec:        10,
		CooldownSec:      60,
	}
	if _, err := store.Alerts.CreateRule(ctx, rule); err != nil {
		t.Fatalf("create rule: %v", err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(config.AlertConfig{}, config.SecretsConfig{}, store)
	eng.nowFunc = func() time.Time { return now }
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("start engine: %v", err)
	}

	makeEv := func(srcIP string) *model.SyslogEvent {
		return &model.SyslogEvent{
			SourceIP:    "192.168.1.1",
			SrcIP:       srcIP,
			CategoryZH:  model.CatLogin,
			RiskLevelZH: model.RiskWarning,
			SummaryZH:   "管理者登入失敗",
		}
	}

	// 2 events inside window -> must NOT trigger.
	eng.OnEvent(makeEv("203.0.113.5"))
	now = now.Add(4 * time.Second)
	eng.OnEvent(makeEv("203.0.113.5"))

	// Advance past 10s window so the first event expires -> total in window is only 2!
	now = now.Add(7 * time.Second) // t=11s (first event at t=0 expired, second at t=4 still valid)
	eng.OnEvent(makeEv("203.0.113.5"))

	// Different src_ip must not count toward 203.0.113.5.
	eng.OnEvent(makeEv("198.51.100.9"))

	// Check no alert triggered yet by flushing/restarting? Wait: stop drains current queue.
	eng.Stop()
	hist, err := store.Alerts.ListHistory(ctx, 10)
	if err != nil {
		t.Fatalf("list history: %v", err)
	}
	if len(hist) != 0 {
		t.Fatalf("expected 0 alerts before threshold met within window, got %d", len(hist))
	}

	// Restart and send 3rd event within window of t=4 and t=11.
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("restart engine: %v", err)
	}
	now = now.Add(2 * time.Second) // t=13s (t=4, t=11, t=13 => 3 events in 10s window!)
	eng.OnEvent(makeEv("203.0.113.5"))
	eng.Stop()

	hist, err = store.Alerts.ListHistory(ctx, 10)
	if err != nil {
		t.Fatalf("list history after trigger: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("expected 1 frequency alert, got %d", len(hist))
	}
	if !strings.Contains(hist[0].DedupKey, "203.0.113.5") {
		t.Fatalf("expected dedup_key to include src_ip, got %q", hist[0].DedupKey)
	}
}

func TestFrequencyMemoryBoundEviction(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	clearRules(t, store)

	rule := &model.AlertRule{
		Name:           "隨機來源洪水防護",
		Enabled:        true,
		RuleType:       "frequency",
		GroupBy:        "src_ip",
		ThresholdCount: 5,
		WindowSec:      60,
		CooldownSec:    60,
	}
	if _, err := store.Alerts.CreateRule(ctx, rule); err != nil {
		t.Fatalf("create rule: %v", err)
	}

	now := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	eng := NewEngine(config.AlertConfig{}, config.SecretsConfig{}, store)
	eng.maxGroupKeys = 128
	eng.maxCooldownKeys = 128
	eng.nowFunc = func() time.Time { return now }
	if err := eng.ReloadRules(ctx); err != nil {
		t.Fatalf("reload rules: %v", err)
	}

	for i := 0; i < 500; i++ {
		now = now.Add(10 * time.Millisecond)
		eng.OnEvent(&model.SyslogEvent{
			SourceIP: "10.0.0.1",
			SrcIP:    fmt.Sprintf("192.0.2.%d", i),
		})
	}

	eng.stateMu.Lock()
	groupCount := len(eng.freqWindows[rule.ID])
	eng.stateMu.Unlock()

	if groupCount > eng.maxGroupKeys {
		t.Fatalf("freqWindows exceeded cap: got %d, want <= %d", groupCount, eng.maxGroupKeys)
	}
}

func TestHeartbeatMonitorLifecycleAndMutedSuppression(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)

	var offlineAlerts []model.Device
	mon := NewHeartbeatMonitor(time.Minute, store.Devices, func(_ context.Context, dev model.Device) {
		offlineAlerts = append(offlineAlerts, dev)
	})

	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

	// Device 1: normal device (timeout 300s).
	mon.OnEvent(&model.SyslogEvent{
		SourceIP:   "10.1.1.1",
		SourceHost: "fg-core",
		Vendor:     model.VendorFortinet,
		Product:    model.ProductFortiGate,
		ReceivedAt: model.FormatUTC(t0),
	})
	// Device 2: muted device (timeout 300s).
	mon.OnEvent(&model.SyslogEvent{
		SourceIP:   "10.1.1.2",
		SourceHost: "lab-switch",
		Vendor:     model.VendorZyXEL,
		Product:    model.ProductSwitch,
		ReceivedAt: model.FormatUTC(t0),
	})

	mon.CheckOnce(ctx, t0.Add(30*time.Second))

	if err := store.Devices.UpdateMeta(ctx, "10.1.1.2", "測試交換器", 300, true); err != nil {
		t.Fatalf("mute device: %v", err)
	}

	d1, err := store.Devices.Get(ctx, "10.1.1.1")
	if err != nil || d1.Status != "online" {
		t.Fatalf("expected 10.1.1.1 online, got %+v err=%v", d1, err)
	}
	if d1.CurrentEPS <= 0 {
		t.Fatalf("expected positive EPS for 10.1.1.1, got %f", d1.CurrentEPS)
	}

	// Advance past 300s timeout: only unmuted 10.1.1.1 should go offline and alert once.
	tOffline := t0.Add(301 * time.Second)
	mon.CheckOnce(ctx, tOffline)
	mon.CheckOnce(ctx, tOffline.Add(60*time.Second))

	if len(offlineAlerts) != 1 || offlineAlerts[0].SourceIP != "10.1.1.1" {
		t.Fatalf("expected single offline alert for 10.1.1.1, got %+v", offlineAlerts)
	}

	d1, _ = store.Devices.Get(ctx, "10.1.1.1")
	if d1.Status != "offline" {
		t.Fatalf("expected 10.1.1.1 offline, got %s", d1.Status)
	}
	d2, _ := store.Devices.Get(ctx, "10.1.1.2")
	if d2.Status != "online" {
		t.Fatalf("expected muted 10.1.1.2 to remain online, got %s", d2.Status)
	}

	// Recovery event brings 10.1.1.1 back online.
	tRecover := tOffline.Add(90 * time.Second)
	mon.OnEvent(&model.SyslogEvent{
		SourceIP:   "10.1.1.1",
		ReceivedAt: model.FormatUTC(tRecover),
	})
	mon.CheckOnce(ctx, tRecover.Add(5*time.Second))

	d1, _ = store.Devices.Get(ctx, "10.1.1.1")
	if d1.Status != "online" {
		t.Fatalf("expected 10.1.1.1 recovered to online, got %s", d1.Status)
	}
	if d1.TotalEvents != 2 {
		t.Fatalf("expected total_events=2, got %d", d1.TotalEvents)
	}

	// Going offline a second time after recovery alerts again.
	mon.CheckOnce(ctx, tRecover.Add(305*time.Second))
	if len(offlineAlerts) != 2 {
		t.Fatalf("expected second offline alert after recovery, got %d", len(offlineAlerts))
	}
}

func TestWebhookTemplatesAndBearerHeader(t *testing.T) {
	templates := []string{"generic", "teams", "slack", "discord", "line"}
	for _, tpl := range templates {
		t.Run(tpl, func(t *testing.T) {
			var gotAuth string
			var gotContentType string
			var gotBody map[string]any

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				gotContentType = r.Header.Get("Content-Type")
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					t.Errorf("decode webhook body: %v", err)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			cfg := config.AlertConfig{
				WebhookTimeoutSec:      5,
				DefaultWebhookTemplate: tpl,
			}
			secrets := config.SecretsConfig{
				WebhookURL:   srv.URL,
				WebhookToken: "secret-test-token",
			}
			eng := NewEngine(cfg, secrets, nil)
			if err := eng.SendTestNotification(context.Background(), "webhook", tpl); err != nil {
				t.Fatalf("SendTestNotification(%s) failed: %v", tpl, err)
			}

			if gotAuth != "Bearer secret-test-token" {
				t.Fatalf("expected Bearer header, got %q", gotAuth)
			}
			if !strings.Contains(gotContentType, "application/json") {
				t.Fatalf("expected JSON content-type, got %q", gotContentType)
			}

			switch tpl {
			case "generic":
				for _, k := range []string{"title", "message", "risk_level", "rule_name", "suppressed_count", "triggered_at"} {
					if _, ok := gotBody[k]; !ok {
						t.Fatalf("generic payload missing key %q: %+v", k, gotBody)
					}
				}
			case "teams":
				if gotBody["@type"] != "MessageCard" || gotBody["themeColor"] == "" {
					t.Fatalf("unexpected teams payload: %+v", gotBody)
				}
			case "slack":
				if _, ok := gotBody["text"]; !ok {
					t.Fatalf("slack payload missing text: %+v", gotBody)
				}
				if blocks, ok := gotBody["blocks"].([]any); !ok || len(blocks) == 0 {
					t.Fatalf("slack payload missing blocks: %+v", gotBody)
				}
			case "discord":
				if embeds, ok := gotBody["embeds"].([]any); !ok || len(embeds) == 0 {
					t.Fatalf("discord payload missing embeds: %+v", gotBody)
				}
			case "line":
				msgs, ok := gotBody["messages"].([]any)
				if !ok || len(msgs) != 1 {
					t.Fatalf("line payload expected 1 message, got %+v", gotBody)
				}
				msgObj, _ := msgs[0].(map[string]any)
				if msgObj["type"] != "text" || msgObj["text"] == "" {
					t.Fatalf("unexpected line message shape: %+v", msgObj)
				}
			}
		})
	}
}

func TestSendTestNotificationValidation(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(config.AlertConfig{}, config.SecretsConfig{}, nil)

	if err := eng.SendTestNotification(ctx, "webhook", "generic"); err == nil || !strings.Contains(err.Error(), "SYSLOG_WEBHOOK_URL") {
		t.Fatalf("expected missing SYSLOG_WEBHOOK_URL error, got %v", err)
	}
	if err := eng.SendTestNotification(ctx, "email", ""); err == nil || !strings.Contains(err.Error(), "SMTP") {
		t.Fatalf("expected missing SMTP config error, got %v", err)
	}

	engWithHost := NewEngine(config.AlertConfig{SMTPHost: "smtp.example.local", SMTPTo: []string{"ops@example.local"}}, config.SecretsConfig{}, nil)
	if err := engWithHost.SendTestNotification(ctx, "email", ""); err == nil || !strings.Contains(err.Error(), "SYSLOG_SMTP_PASSWORD") {
		t.Fatalf("expected missing SYSLOG_SMTP_PASSWORD error, got %v", err)
	}

	if err := eng.SendTestNotification(ctx, "sms", ""); err == nil {
		t.Fatalf("expected unsupported channel error")
	}

	// Non-2xx webhook response returns clear error.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "invalid token", http.StatusUnauthorized)
	}))
	defer badSrv.Close()

	engBadHook := NewEngine(
		config.AlertConfig{WebhookTimeoutSec: 5},
		config.SecretsConfig{WebhookURL: badSrv.URL},
		nil,
	)
	if err := engBadHook.SendTestNotification(ctx, "webhook", "generic"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401 error, got %v", err)
	}
}

func TestEventIDRuleTrigger(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	clearRules(t, store)

	rule := &model.AlertRule{
		Name:           "偵測新增帳號事件",
		Enabled:        true,
		RuleType:       "event_id",
		MatchEventID:   "4720",
		GroupBy:        "source_ip",
		ThresholdCount: 1,
		WindowSec:      60,
		CooldownSec:    300,
	}
	if _, err := store.Alerts.CreateRule(ctx, rule); err != nil {
		t.Fatalf("create event_id rule: %v", err)
	}

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	eng := NewEngine(config.AlertConfig{}, config.SecretsConfig{}, store)
	eng.nowFunc = func() time.Time { return now }
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("start engine: %v", err)
	}

	// Non-matching EventID must not trigger.
	eng.OnEvent(&model.SyslogEvent{
		SourceIP:  "10.0.0.9",
		EventID:   "4624",
		SummaryZH: "帳號登入成功",
	})
	// Matching EventID triggers immediately.
	eng.OnEvent(&model.SyslogEvent{
		SourceIP:    "10.0.0.9",
		EventID:     "4720",
		RiskLevelZH: model.RiskWarning,
		SummaryZH:   "新增本機帳號 backdoor_admin",
	})

	eng.Stop()

	hist, err := store.Alerts.ListHistory(ctx, 10)
	if err != nil {
		t.Fatalf("list history: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("expected 1 alert for event_id 4720, got %d: %+v", len(hist), hist)
	}
	if hist[0].RuleName != "偵測新增帳號事件" {
		t.Fatalf("unexpected rule_name: %q", hist[0].RuleName)
	}
	if !strings.Contains(hist[0].MessageZH, "backdoor_admin") {
		t.Fatalf("expected alert message to include event summary, got %q", hist[0].MessageZH)
	}
}

func TestHeartbeatMonitorPromptDirtyFlush(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := openTestStore(t)
	// Long checkInterval (60s) proves newly seen devices are flushed promptly without waiting 60s.
	mon := NewHeartbeatMonitor(60*time.Second, store.Devices, nil)
	mon.Start(ctx)
	defer mon.Stop()

	now := time.Now().UTC()
	mon.OnEvent(&model.SyslogEvent{
		SourceIP:   "10.2.3.4",
		SourceHost: "dc-01",
		Vendor:     model.VendorMicrosoft,
		Product:    model.ProductWindowsServer,
		ReceivedAt: model.FormatUTC(now),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		dev, err := store.Devices.Get(ctx, "10.2.3.4")
		if err == nil && dev.Status == "online" && dev.TotalEvents == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected device 10.2.3.4 to be flushed promptly within 2s despite 60s checkInterval")
}
