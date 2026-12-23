package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"syslog-guard/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nested", "syslog_guard.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestOpenMigrationAndDefaultAlertRules(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "data", "guard.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	// Verify all 7 tables exist.
	expectedTables := []string{
		"syslog_events",
		"devices",
		"alert_rules",
		"alert_history",
		"archive_records",
		"system_settings",
		"runtime_stats",
	}
	for _, tbl := range expectedTables {
		var name string
		err := st.DB().QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='table' AND name=?;", tbl,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q to exist: %v", tbl, err)
		}
	}

	// Verify indexes exist (11 on syslog_events + 1 devices + 2 alert_history + 1 archive_records = 15).
	expectedIndexes := []string{
		"idx_events_event_time",
		"idx_events_received_at",
		"idx_events_source_time",
		"idx_events_category_time",
		"idx_events_risk_time",
		"idx_events_vendor_time",
		"idx_events_action",
		"idx_events_policy_id",
		"idx_events_event_id",
		"idx_events_src_ip_time",
		"idx_events_parse_error",
		"idx_devices_status_lastseen",
		"idx_alert_history_time",
		"idx_alert_history_dedup",
		"idx_archives_date_ip",
	}
	for _, idx := range expectedIndexes {
		var name string
		err := st.DB().QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='index' AND name=?;", idx,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected index %q to exist: %v", idx, err)
		}
	}

	// Verify PRAGMAs.
	var journalMode string
	if err := st.DB().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var autoVacuum int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA auto_vacuum;").Scan(&autoVacuum); err != nil {
		t.Fatalf("query auto_vacuum: %v", err)
	}
	if autoVacuum != 2 {
		t.Fatalf("expected auto_vacuum=2 (INCREMENTAL), got %d", autoVacuum)
	}

	// Verify 3 default Traditional Chinese alert rules seeded.
	rules, err := st.Alerts.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules failed: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 seeded alert rules, got %d", len(rules))
	}
	if rules[0].Name != "高危險安全事件即時告警" || rules[0].RuleType != "risk_level" || rules[0].MatchRiskLevelZH != model.RiskDanger {
		t.Fatalf("unexpected rule[0]: %+v", rules[0])
	}
	if rules[1].Name != "暴力破解偵測（5分鐘內同來源登入失敗超過10次）" || rules[1].RuleType != "frequency" || rules[1].ThresholdCount != 10 {
		t.Fatalf("unexpected rule[1]: %+v", rules[1])
	}
	if rules[2].Name != "設備失聯提醒" || rules[2].RuleType != "heartbeat_offline" {
		t.Fatalf("unexpected rule[2]: %+v", rules[2])
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Reopen and verify seeding is idempotent.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	rules2, err := st2.Alerts.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules after reopen failed: %v", err)
	}
	if len(rules2) != 3 {
		t.Fatalf("expected 3 alert rules after reopen, got %d", len(rules2))
	}
}

func TestOpenMemoryDB(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	rules, err := st.Alerts.ListRules(context.Background())
	if err != nil {
		t.Fatalf("ListRules failed: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 default rules in :memory:, got %d", len(rules))
	}
}

func TestEventsBatchInsertQueryKPIAndRetention(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Empty and nil batch should be no-ops.
	if err := st.Events.InsertBatch(ctx, nil); err != nil {
		t.Fatalf("InsertBatch(nil) failed: %v", err)
	}
	if err := st.Events.InsertBatch(ctx, []*model.SyslogEvent{nil}); err != nil {
		t.Fatalf("InsertBatch([nil]) failed: %v", err)
	}

	// Seed a device with a custom display_name to verify LEFT JOIN.
	baseTime := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if err := st.Devices.UpsertHeartbeat(ctx, "192.168.1.1", "fw-hq", model.VendorFortinet, model.ProductFortiGate, model.FormatUTC(baseTime), 0, 12.5, "online"); err != nil {
		t.Fatalf("UpsertHeartbeat failed: %v", err)
	}
	if err := st.Devices.UpdateMeta(ctx, "192.168.1.1", "總部防火牆", 180, false); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}
	if err := st.Devices.UpsertHeartbeat(ctx, "192.168.1.2", "win-dc01", model.VendorMicrosoft, model.ProductWindowsServer, model.FormatUTC(baseTime.Add(-20*time.Minute)), 0, 0, "offline"); err != nil {
		t.Fatalf("UpsertHeartbeat device2 failed: %v", err)
	}

	// Insert 1000 events spanning yesterday and today.
	const totalEvents = 1000
	batch := make([]*model.SyslogEvent, 0, totalEvents)
	for i := 0; i < totalEvents; i++ {
		var evTime time.Time
		if i < 600 {
			// Yesterday (expired for retention test).
			evTime = baseTime.Add(-48*time.Hour + time.Duration(i)*time.Second)
		} else {
			// Today (UTC 2026-12-23).
			evTime = baseTime.Add(time.Duration(i-600) * time.Second)
		}

		risk := model.RiskNormal
		cat := model.CatNetwork
		vendor := model.VendorFortinet
		srcIP := "192.168.1.1"
		parseErr := false
		summary := fmt.Sprintf("一般連線事件 %d", i)
		action := "allow"
		policyID := "10"
		eventID := ""

		switch {
		case i == 610:
			risk = model.RiskDanger
			cat = model.CatSecurityBlock
			summary = "偵測到高危險IPS攻擊 100%"
			action = "deny"
			policyID = "99"
		case i >= 620 && i < 625:
			risk = model.RiskWarning
			cat = model.CatLogin
			vendor = model.VendorMicrosoft
			srcIP = "192.168.1.2"
			eventID = "4625"
			summary = "Windows 登入失敗"
			action = "failed"
		case i >= 630 && i < 640:
			risk = model.RiskNotice
			cat = model.CatSecurityBlock
			action = "block"
			summary = "防火牆攔截可疑連線"
		case i == 650:
			parseErr = true
			summary = "解析失敗的原始封包"
		}

		batch = append(batch, &model.SyslogEvent{
			ReceivedAt:    model.FormatUTC(evTime.Add(10 * time.Millisecond)),
			EventTime:     model.FormatUTC(evTime),
			SourceIP:      srcIP,
			SourceHost:    "host-01",
			Vendor:        vendor,
			Product:       model.ProductFortiGate,
			Facility:      16,
			Severity:      5,
			ParseError:    parseErr,
			RawMessage:    fmt.Sprintf("raw-%d user=admin", i),
			SummaryZH:     summary,
			RiskLevelZH:   risk,
			CategoryZH:    cat,
			LogType:       "traffic",
			LogSubtype:    "forward",
			Action:        action,
			PolicyID:      policyID,
			EventID:       eventID,
			SrcIP:         "203.0.113.5",
			SrcPort:       54321,
			DstIP:         "198.51.100.1",
			DstPort:       443,
			UserName:      "alice",
			InterfaceName: "wan1",
			ExtraFields:   map[string]any{"idx": float64(i)},
		})
	}

	if err := st.Events.InsertBatch(ctx, batch); err != nil {
		t.Fatalf("InsertBatch(1000) failed: %v", err)
	}
	if batch[0].ID <= 0 {
		t.Fatalf("expected generated ID on inserted event, got %d", batch[0].ID)
	}

	// Default limit should be 100 and totalCount should be 1000.
	items, total, err := st.Events.QueryEvents(ctx, model.EventFilter{})
	if err != nil {
		t.Fatalf("QueryEvents default failed: %v", err)
	}
	if total != 1000 || len(items) != 100 {
		t.Fatalf("expected total=1000 len=100, got total=%d len=%d", total, len(items))
	}

	// Cap check: Limit > 1000 clamped to 1000.
	items, total, err = st.Events.QueryEvents(ctx, model.EventFilter{Limit: 5000})
	if err != nil {
		t.Fatalf("QueryEvents max limit failed: %v", err)
	}
	if total != 1000 || len(items) != 1000 {
		t.Fatalf("expected total=1000 len=1000, got total=%d len=%d", total, len(items))
	}

	// Preset OnlyImportant: 1 danger + 5 warning + 10 notice = 16.
	imp, impTotal, err := st.Events.QueryEvents(ctx, model.EventFilter{OnlyImportant: true})
	if err != nil {
		t.Fatalf("QueryEvents OnlyImportant failed: %v", err)
	}
	if impTotal != 16 || len(imp) != 16 {
		t.Fatalf("expected 16 important events, got total=%d len=%d", impTotal, len(imp))
	}

	// Verify LEFT JOIN populated DeviceDisplayName.
	var foundJoined bool
	for _, ev := range imp {
		if ev.SourceIP == "192.168.1.1" && ev.DeviceDisplayName == "總部防火牆" {
			foundJoined = true
			break
		}
	}
	if !foundJoined {
		t.Fatal("expected DeviceDisplayName '總部防火牆' from LEFT JOIN")
	}

	// Verify SQLi attempt returns 0 results safely.
	sqli, sqliTotal, err := st.Events.QueryEvents(ctx, model.EventFilter{
		Keyword: "' OR 1=1 --",
	})
	if err != nil {
		t.Fatalf("QueryEvents SQLi keyword failed: %v", err)
	}
	if sqliTotal != 0 || len(sqli) != 0 {
		t.Fatalf("expected 0 events for SQLi keyword, got %d", sqliTotal)
	}

	sqli2, sqli2Total, err := st.Events.QueryEvents(ctx, model.EventFilter{
		SourceIP: "' OR '1'='1",
	})
	if err != nil {
		t.Fatalf("QueryEvents SQLi source_ip failed: %v", err)
	}
	if sqli2Total != 0 || len(sqli2) != 0 {
		t.Fatalf("expected 0 events for SQLi source_ip, got %d", sqli2Total)
	}

	// Verify LIKE wildcard escaping matches literal '100%'.
	pct, pctTotal, err := st.Events.QueryEvents(ctx, model.EventFilter{Keyword: "100%"})
	if err != nil {
		t.Fatalf("QueryEvents wildcard keyword failed: %v", err)
	}
	if pctTotal != 1 || len(pct) != 1 || pct[0].RiskLevelZH != model.RiskDanger {
		t.Fatalf("expected 1 literal '100%%' event, got total=%d", pctTotal)
	}

	// ParseErrorOnly filter.
	pe, peTotal, err := st.Events.QueryEvents(ctx, model.EventFilter{ParseErrorOnly: true})
	if err != nil {
		t.Fatalf("QueryEvents ParseErrorOnly failed: %v", err)
	}
	if peTotal != 1 || !pe[0].ParseError {
		t.Fatalf("expected 1 parse_error event, got total=%d", peTotal)
	}

	// Vendor + Category + FromUTC/ToUTC filter.
	winEvs, winTotal, err := st.Events.QueryEvents(ctx, model.EventFilter{
		Vendor:     model.VendorMicrosoft,
		CategoryZH: model.CatLogin,
		FromUTC:    model.FormatUTC(baseTime),
		ToUTC:      model.FormatUTC(baseTime.Add(1 * time.Hour)),
	})
	if err != nil {
		t.Fatalf("QueryEvents combined filter failed: %v", err)
	}
	if winTotal != 5 || len(winEvs) != 5 {
		t.Fatalf("expected 5 microsoft login events, got total=%d", winTotal)
	}

	// GetEventByID + ExtraFields round-trip.
	gotEv, err := st.Events.GetEventByID(ctx, pct[0].ID)
	if err != nil {
		t.Fatalf("GetEventByID failed: %v", err)
	}
	if gotEv.DeviceDisplayName != "總部防火牆" || gotEv.ExtraFields["idx"] != float64(610) {
		t.Fatalf("unexpected GetEventByID result: %+v", gotEv)
	}
	if _, err := st.Events.GetEventByID(ctx, 9999999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for missing event, got %v", err)
	}

	// QueryForExport.
	exp, err := st.Events.QueryForExport(ctx, model.EventFilter{CategoryZH: model.CatSecurityBlock}, 5)
	if err != nil {
		t.Fatalf("QueryForExport failed: %v", err)
	}
	if len(exp) != 5 {
		t.Fatalf("expected 5 exported events, got %d", len(exp))
	}

	// AddDropped + GetDashboardKPI.
	if err := st.Settings.AddDropped(ctx, 42); err != nil {
		t.Fatalf("AddDropped failed: %v", err)
	}
	kpi, err := st.Events.GetDashboardKPI(ctx, baseTime.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("GetDashboardKPI failed: %v", err)
	}
	if kpi.TodayBlockedCount != 11 {
		t.Fatalf("expected TodayBlockedCount=11, got %d", kpi.TodayBlockedCount)
	}
	if kpi.TodayLoginFailCount != 5 {
		t.Fatalf("expected TodayLoginFailCount=5, got %d", kpi.TodayLoginFailCount)
	}
	if kpi.TodayDangerCount != 1 {
		t.Fatalf("expected TodayDangerCount=1, got %d", kpi.TodayDangerCount)
	}
	if kpi.TotalDevices != 2 || kpi.OnlineDevices != 1 || kpi.OfflineDevices != 1 {
		t.Fatalf("unexpected device KPIs: %+v", kpi)
	}
	if kpi.DroppedEventsCount != 42 {
		t.Fatalf("expected DroppedEventsCount=42, got %d", kpi.DroppedEventsCount)
	}

	// FetchExpiredEvents (should return 600 ordered ASC) + chunked DeleteEventsByIDs (>500).
	cutoff := model.FormatUTC(baseTime.Add(-1 * time.Hour))
	expired, err := st.Events.FetchExpiredEvents(ctx, cutoff, 1000)
	if err != nil {
		t.Fatalf("FetchExpiredEvents failed: %v", err)
	}
	if len(expired) != 600 {
		t.Fatalf("expected 600 expired events, got %d", len(expired))
	}
	if expired[0].EventTime >= expired[len(expired)-1].EventTime {
		t.Fatalf("expected expired events ordered ASC, got first=%s last=%s", expired[0].EventTime, expired[len(expired)-1].EventTime)
	}

	ids := make([]int64, len(expired))
	for i, ev := range expired {
		ids[i] = ev.ID
	}
	if err := st.Events.DeleteEventsByIDs(ctx, ids); err != nil {
		t.Fatalf("DeleteEventsByIDs(600) failed: %v", err)
	}
	if err := st.IncrementalVacuum(ctx); err != nil {
		t.Fatalf("IncrementalVacuum failed: %v", err)
	}

	_, remaining, err := st.Events.QueryEvents(ctx, model.EventFilter{Limit: 1})
	if err != nil {
		t.Fatalf("QueryEvents after delete failed: %v", err)
	}
	if remaining != 400 {
		t.Fatalf("expected 400 remaining events, got %d", remaining)
	}
}

func TestDevicesRepoPreserveMetaOnHeartbeat(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	t1 := "2026-12-23T01:00:00.000Z"
	t2 := "2026-12-23T02:00:00.000Z"
	tOlder := "2026-12-23T00:30:00.000Z"

	if err := st.Devices.UpsertHeartbeat(ctx, "10.0.0.1", "core-sw", model.VendorAruba, model.ProductSwitch, t1, 100, 1.5, "online"); err != nil {
		t.Fatalf("initial UpsertHeartbeat failed: %v", err)
	}
	if err := st.Devices.UpdateMeta(ctx, "10.0.0.1", "核心交換器", 900, true); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}

	// Second heartbeat with empty metadata and older timestamp must preserve display_name, timeout, muted, hostname, vendor, product, and latest last_seen.
	if err := st.Devices.UpsertHeartbeat(ctx, "10.0.0.1", "", "", "", tOlder, 50, 2.2, "online"); err != nil {
		t.Fatalf("second UpsertHeartbeat failed: %v", err)
	}
	d, err := st.Devices.Get(ctx, "10.0.0.1")
	if err != nil {
		t.Fatalf("Get device failed: %v", err)
	}
	if d.DisplayName != "核心交換器" || d.HeartbeatTimeoutSec != 900 || !d.Muted {
		t.Fatalf("user metadata was overwritten: %+v", d)
	}
	if d.Hostname != "core-sw" || d.Vendor != model.VendorAruba || d.Product != model.ProductSwitch {
		t.Fatalf("existing device identity was cleared: %+v", d)
	}
	if d.TotalEvents != 150 || d.CurrentEPS != 2.2 || d.LastSeen != t1 {
		t.Fatalf("unexpected metrics after upsert: %+v", d)
	}

	// Newer heartbeat advances last_seen.
	if err := st.Devices.UpsertHeartbeat(ctx, "10.0.0.1", "core-sw-v2", "", "", t2, 25, 3.0, "online"); err != nil {
		t.Fatalf("third UpsertHeartbeat failed: %v", err)
	}
	if err := st.Devices.SetStatus(ctx, "10.0.0.1", "offline", t2); err != nil {
		t.Fatalf("SetStatus failed: %v", err)
	}

	list, err := st.Devices.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List devices failed: len=%d err=%v", len(list), err)
	}
	if list[0].Status != "offline" || list[0].LastSeen != t2 || list[0].Hostname != "core-sw-v2" || list[0].TotalEvents != 175 {
		t.Fatalf("unexpected device state: %+v", list[0])
	}

	if err := st.Devices.SetStatus(ctx, "10.0.0.99", "offline", t2); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for missing device SetStatus, got %v", err)
	}
}

func TestAlertsRepoCRUDAndHistory(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	rule := &model.AlertRule{
		Name:             "測試規則",
		Enabled:          true,
		RuleType:         "event_id",
		MatchVendor:      model.VendorMicrosoft,
		MatchCategoryZH:  model.CatAccountChange,
		MatchRiskLevelZH: model.RiskWarning,
		MatchEventID:     "4720",
		MatchAction:      "created",
		GroupBy:          "source_ip",
		ThresholdCount:   2,
		WindowSec:        120,
		CooldownSec:      600,
		NotifyEmail:      true,
		NotifyWebhook:    true,
		WebhookTemplate:  `{"text":"{{title}}"}`,
	}

	id, err := st.Alerts.CreateRule(ctx, rule)
	if err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}
	if id <= 0 {
		t.Fatalf("expected positive rule id, got %d", id)
	}

	got, err := st.Alerts.GetRule(ctx, id)
	if err != nil {
		t.Fatalf("GetRule failed: %v", err)
	}
	if got.Name != "測試規則" || !got.NotifyEmail || !got.NotifyWebhook || got.MatchEventID != "4720" {
		t.Fatalf("unexpected GetRule result: %+v", got)
	}

	got.Name = "更新後規則"
	got.Enabled = false
	if err := st.Alerts.UpdateRule(ctx, got); err != nil {
		t.Fatalf("UpdateRule failed: %v", err)
	}
	updated, err := st.Alerts.GetRule(ctx, id)
	if err != nil {
		t.Fatalf("GetRule after update failed: %v", err)
	}
	if updated.Name != "更新後規則" || updated.Enabled {
		t.Fatalf("unexpected updated rule: %+v", updated)
	}

	// Insert alert history referencing rule + one without rule_id.
	h1 := &model.AlertHistory{
		RuleID:          &id,
		RuleName:        updated.Name,
		DedupKey:        "rule:test:1",
		RiskLevelZH:     model.RiskDanger,
		TitleZH:         "帳號建立告警",
		MessageZH:       "偵測到新增帳號",
		SuppressedCount: 3,
		Channel:         "webhook",
		DeliveryStatus:  "sent",
		TriggeredAt:     "2026-12-23T05:00:00.000Z",
	}
	h2 := &model.AlertHistory{
		RuleName:       "系統告警",
		DedupKey:       "sys:disk",
		RiskLevelZH:    model.RiskWarning,
		TitleZH:        "磁碟空間警告",
		MessageZH:      "剩餘空間不足",
		Channel:        "email",
		DeliveryStatus: "failed",
		ErrorDetail:    "smtp timeout",
		TriggeredAt:    "2026-12-23T06:00:00.000Z",
	}
	if err := st.Alerts.InsertHistory(ctx, h1); err != nil {
		t.Fatalf("InsertHistory(h1) failed: %v", err)
	}
	if err := st.Alerts.InsertHistory(ctx, h2); err != nil {
		t.Fatalf("InsertHistory(h2) failed: %v", err)
	}

	// Delete rule -> history should remain with rule_id set to NULL.
	if err := st.Alerts.DeleteRule(ctx, id); err != nil {
		t.Fatalf("DeleteRule failed: %v", err)
	}
	if err := st.Alerts.DeleteRule(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows deleting missing rule, got %v", err)
	}

	history, err := st.Alerts.ListHistory(ctx, 10)
	if err != nil {
		t.Fatalf("ListHistory failed: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("expected 2 history items, got %d", len(history))
	}
	if history[0].TitleZH != "磁碟空間警告" {
		t.Fatalf("expected newest history first, got %+v", history[0])
	}
	if history[1].RuleID != nil {
		t.Fatalf("expected RuleID to be NULL after ON DELETE SET NULL, got %v", *history[1].RuleID)
	}
}

func TestArchivesRepoUpsertVerifyAndQuota(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	rec1 := &model.ArchiveRecord{
		ArchiveDate:  "2026-12-01",
		SourceIP:     "192.168.1.1",
		RelPath:      "2026-12/2026-12-01_192.168.1.1.jsonl.gz",
		EventCount:   100,
		SizeBytes:    2048,
		SHA256Hash:   "aaa",
		VerifyStatus: "ok",
	}
	id1, err := st.Archives.Insert(ctx, rec1)
	if err != nil {
		t.Fatalf("Insert rec1 failed: %v", err)
	}

	// Upsert with same rel_path should update fields and keep the same ID.
	rec1Update := &model.ArchiveRecord{
		ArchiveDate:  "2026-12-01",
		SourceIP:     "192.168.1.1",
		RelPath:      rec1.RelPath,
		EventCount:   250,
		SizeBytes:    4096,
		SHA256Hash:   "bbb",
		VerifyStatus: "pending",
	}
	id1Upsert, err := st.Archives.Upsert(ctx, rec1Update)
	if err != nil {
		t.Fatalf("Upsert rec1 failed: %v", err)
	}
	if id1Upsert != id1 {
		t.Fatalf("expected upsert to preserve id=%d, got %d", id1, id1Upsert)
	}

	rec2 := &model.ArchiveRecord{
		ArchiveDate:  "2026-12-02",
		SourceIP:     "192.168.1.2",
		RelPath:      "2026-12/2026-12-02_192.168.1.2.jsonl.gz",
		EventCount:   300,
		SizeBytes:    8192,
		SHA256Hash:   "ccc",
		VerifyStatus: "ok",
	}
	id2, err := st.Archives.Upsert(ctx, rec2)
	if err != nil {
		t.Fatalf("Upsert rec2 failed: %v", err)
	}

	got1, err := st.Archives.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get rec1 failed: %v", err)
	}
	if got1.EventCount != 250 || got1.SizeBytes != 4096 || got1.SHA256Hash != "bbb" || got1.VerifyStatus != "pending" {
		t.Fatalf("unexpected upserted rec1: %+v", got1)
	}

	// Verify status update.
	ts := "2026-12-23T08:00:00.000Z"
	if err := st.Archives.UpdateVerifyStatus(ctx, id1, "ok", ts); err != nil {
		t.Fatalf("UpdateVerifyStatus failed: %v", err)
	}

	totalBytes, err := st.Archives.TotalActiveBytes(ctx)
	if err != nil {
		t.Fatalf("TotalActiveBytes failed: %v", err)
	}
	if totalBytes != 4096+8192 {
		t.Fatalf("expected total active bytes=12288, got %d", totalBytes)
	}

	oldest, err := st.Archives.ListActiveOldestFirst(ctx)
	if err != nil {
		t.Fatalf("ListActiveOldestFirst failed: %v", err)
	}
	if len(oldest) != 2 || oldest[0].ID != id1 || oldest[1].ID != id2 {
		t.Fatalf("unexpected ListActiveOldestFirst order: %+v", oldest)
	}

	// Mark oldest pruned and confirm quota helpers exclude it.
	if err := st.Archives.UpdateVerifyStatus(ctx, id1, "pruned", ts); err != nil {
		t.Fatalf("UpdateVerifyStatus(pruned) failed: %v", err)
	}
	totalBytes, err = st.Archives.TotalActiveBytes(ctx)
	if err != nil {
		t.Fatalf("TotalActiveBytes after prune failed: %v", err)
	}
	if totalBytes != 8192 {
		t.Fatalf("expected total active bytes=8192 after prune, got %d", totalBytes)
	}

	listed, err := st.Archives.List(ctx, 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("List archives failed: len=%d err=%v", len(listed), err)
	}
	if listed[0].ID != id2 {
		t.Fatalf("expected newest archive first in List, got %+v", listed[0])
	}
}

func TestSettingsAndStatsRepo(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	_, ok, err := st.Settings.Get(ctx, "retention_days")
	if err != nil || ok {
		t.Fatalf("expected missing key, got ok=%v err=%v", ok, err)
	}

	if err := st.Settings.Set(ctx, "retention_days", "30"); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if err := st.Settings.Set(ctx, "retention_days", "90"); err != nil {
		t.Fatalf("Set overwrite failed: %v", err)
	}
	if err := st.Settings.Set(ctx, "archive_dir", "D:/archives"); err != nil {
		t.Fatalf("Set archive_dir failed: %v", err)
	}

	val, ok, err := st.Settings.Get(ctx, "retention_days")
	if err != nil || !ok || val != "90" {
		t.Fatalf("expected retention_days=90, got val=%q ok=%v err=%v", val, ok, err)
	}

	all, err := st.Settings.GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll failed: %v", err)
	}
	if len(all) != 2 || all["archive_dir"] != "D:/archives" {
		t.Fatalf("unexpected GetAll result: %+v", all)
	}

	// Stats & dropped events.
	v0, err := st.Settings.GetDropped(ctx)
	if err != nil || v0 != 0 {
		t.Fatalf("expected initial dropped=0, got %d err=%v", v0, err)
	}
	if err := st.Settings.AddDropped(ctx, 10); err != nil {
		t.Fatalf("AddDropped(10) failed: %v", err)
	}
	if err := st.Settings.AddDropped(ctx, 5); err != nil {
		t.Fatalf("AddDropped(5) failed: %v", err)
	}
	dropped, err := st.Settings.GetDropped(ctx)
	if err != nil || dropped != 15 {
		t.Fatalf("expected dropped=15, got %d err=%v", dropped, err)
	}

	if err := st.Settings.AddStat(ctx, "custom_counter", 7); err != nil {
		t.Fatalf("AddStat failed: %v", err)
	}
	cc, err := st.Settings.GetStat(ctx, "custom_counter")
	if err != nil || cc != 7 {
		t.Fatalf("expected custom_counter=7, got %d err=%v", cc, err)
	}
}
