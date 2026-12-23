package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"syslog-guard/internal/config"
	"syslog-guard/internal/ingest"
	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

type fakePipeline struct {
	mu    sync.RWMutex
	stats ingest.PipelineStats
}

func (f *fakePipeline) Stats() ingest.PipelineStats {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.stats
}

type fakeAlerts struct {
	mu          sync.Mutex
	reloadCount int
	lastChannel string
	lastTpl     string
	testErr     error
}

func (f *fakeAlerts) ReloadRules(ctx context.Context) error {
	f.mu.Lock()
	f.reloadCount++
	f.mu.Unlock()
	return nil
}

func (f *fakeAlerts) SendTestNotification(ctx context.Context, channel, template string) error {
	f.mu.Lock()
	f.lastChannel = channel
	f.lastTpl = template
	err := f.testErr
	f.mu.Unlock()
	return err
}

type fakeArchives struct {
	baseDir     string
	runCount    int
	verifyResp  string
	verifyHash  string
	verifyErr   error
	rejectPaths map[string]bool
}

func (f *fakeArchives) RunOnce(ctx context.Context) (int, error) {
	return f.runCount, nil
}

func (f *fakeArchives) VerifyRecord(ctx context.Context, rec model.ArchiveRecord) (string, string, error) {
	if f.verifyErr != nil {
		return "", "", f.verifyErr
	}
	return f.verifyResp, f.verifyHash, nil
}

func (f *fakeArchives) ResolveArchivePath(relPath string) (string, error) {
	if f.rejectPaths != nil && f.rejectPaths[relPath] {
		return "", errors.New("path traversal detected")
	}
	if strings.Contains(relPath, "..") || filepath.IsAbs(relPath) {
		return "", errors.New("path traversal detected")
	}
	cleanBase := filepath.Clean(f.baseDir)
	joined := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relPath)))
	if !strings.HasPrefix(joined, cleanBase+string(filepath.Separator)) {
		return "", errors.New("path outside archive dir")
	}
	return joined, nil
}

type testEnv struct {
	store    *storage.Store
	cfg      *config.Config
	pipeline *fakePipeline
	alerts   *fakeAlerts
	archives *fakeArchives
	server   *Server
	archDir  string
}

func newTestEnv(t *testing.T, mutateCfg func(*config.Config)) *testEnv {
	t.Helper()
	tmp := t.TempDir()
	store, err := storage.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	archDir := filepath.Join(tmp, "archives")
	if err := os.MkdirAll(archDir, 0o755); err != nil {
		t.Fatalf("mkdir archives: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "test.db")
	cfg.Storage.ArchiveDir = archDir
	cfg.Secrets.SessionSecret = "test-session-secret-0123456789abcdef"
	if mutateCfg != nil {
		mutateCfg(cfg)
	}

	pl := &fakePipeline{stats: ingest.PipelineStats{QueueDepth: 3, QueueCapacity: 1000}}
	al := &fakeAlerts{}
	ar := &fakeArchives{baseDir: archDir, runCount: 5, verifyResp: "ok", verifyHash: "abc123"}

	srv := NewServer(cfg, store, pl, al, ar)
	return &testEnv{
		store:    store,
		cfg:      cfg,
		pipeline: pl,
		alerts:   al,
		archives: ar,
		server:   srv,
		archDir:  archDir,
	}
}

func doReq(h http.Handler, method, target string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthDisabledAndInsecureLANWarning(t *testing.T) {
	env := newTestEnv(t, func(c *config.Config) {
		c.Server.ListenAddr = "0.0.0.0:8080"
	})

	rec := doReq(env.server.Handler(), http.MethodGet, "/api/auth/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	var st authStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if st.AuthEnabled || !st.Authenticated || !st.InsecureLANWarning {
		t.Fatalf("unexpected auth status: %+v", st)
	}

	dash := doReq(env.server.Handler(), http.MethodGet, "/api/dashboard", nil)
	if dash.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d, want 200", dash.Code)
	}
	var kpi model.DashboardKPI
	if err := json.Unmarshal(dash.Body.Bytes(), &kpi); err != nil {
		t.Fatalf("decode kpi: %v", err)
	}
	if !kpi.InsecureLANWarning {
		t.Fatalf("expected InsecureLANWarning=true in dashboard")
	}
}

func TestAuthEnabledFlow(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("SuperSecret!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	env := newTestEnv(t, func(c *config.Config) {
		c.Server.ListenAddr = "0.0.0.0:8080"
		c.Secrets.AdminPasswordHash = string(hash)
	})

	// Unauthenticated access to protected route -> 401
	unauth := doReq(env.server.Handler(), http.MethodGet, "/api/events", nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /api/events status=%d, want 401", unauth.Code)
	}

	// Auth status exposes auth_enabled=true, authenticated=false, insecure_lan_warning=false
	stRec := doReq(env.server.Handler(), http.MethodGet, "/api/auth/status", nil)
	var st authStatusResponse
	_ = json.Unmarshal(stRec.Body.Bytes(), &st)
	if !st.AuthEnabled || st.Authenticated || st.InsecureLANWarning {
		t.Fatalf("unexpected status before login: %+v", st)
	}

	// Wrong password -> 401
	bad := doReq(env.server.Handler(), http.MethodPost, "/api/auth/login", map[string]string{"password": "wrong"})
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status=%d, want 401", bad.Code)
	}

	// Right password -> 200 with HttpOnly syslog_session cookie
	ok := doReq(env.server.Handler(), http.MethodPost, "/api/auth/login", map[string]string{"password": "SuperSecret!"})
	if ok.Code != http.StatusOK {
		t.Fatalf("login status=%d, want 200 body=%s", ok.Code, ok.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range ok.Result().Cookies() {
		if c.Name == "syslog_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("missing syslog_session cookie")
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode || sessionCookie.Path != "/" {
		t.Fatalf("insecure cookie attrs: %+v", sessionCookie)
	}

	// Tampered cookie -> 401
	tampered := *sessionCookie
	tampered.Value = sessionCookie.Value + "x"
	if rec := doReq(env.server.Handler(), http.MethodGet, "/api/events", nil, &tampered); rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered cookie status=%d, want 401", rec.Code)
	}

	// Valid cookie -> 200
	authed := doReq(env.server.Handler(), http.MethodGet, "/api/events", nil, sessionCookie)
	if authed.Code != http.StatusOK {
		t.Fatalf("authed /api/events status=%d, want 200", authed.Code)
	}

	// Logout clears cookie
	logout := doReq(env.server.Handler(), http.MethodPost, "/api/auth/logout", nil, sessionCookie)
	if logout.Code != http.StatusOK {
		t.Fatalf("logout status=%d, want 200", logout.Code)
	}
}

func TestDashboardTrafficLights(t *testing.T) {
	ctx := context.Background()
	now := model.FormatUTC(time.Now().UTC())

	// Green state
	env := newTestEnv(t, nil)
	kpi := fetchKPI(t, env)
	if kpi.SystemStatus != "green" || kpi.StatusReasonZH != "目前系統與所有設備運作正常" {
		t.Fatalf("expected green, got %+v", kpi)
	}

	// Yellow state (offline device)
	_ = env.store.Devices.UpsertHeartbeat(ctx, "192.168.1.1", "fw01", "fortinet", "fortigate", now, 1, 0.1, "offline")
	kpi = fetchKPI(t, env)
	if kpi.SystemStatus != "yellow" || !strings.Contains(kpi.StatusReasonZH, "失聯") {
		t.Fatalf("expected yellow (offline), got %+v", kpi)
	}

	// Red state (danger event)
	_ = env.store.Events.InsertBatch(ctx, []*model.SyslogEvent{{
		ReceivedAt: now, EventTime: now, SourceIP: "192.168.1.1",
		SummaryZH: "高危險測試事件", RiskLevelZH: model.RiskDanger, CategoryZH: model.CatSecurityBlock,
	}})
	kpi = fetchKPI(t, env)
	if kpi.SystemStatus != "red" || !strings.Contains(kpi.StatusReasonZH, "高危險") {
		t.Fatalf("expected red (danger), got %+v", kpi)
	}

	// Red state (dropped events from live pipeline)
	env2 := newTestEnv(t, nil)
	env2.pipeline.mu.Lock()
	env2.pipeline.stats.DroppedCount = 42
	env2.pipeline.mu.Unlock()
	kpi2 := fetchKPI(t, env2)
	if kpi2.SystemStatus != "red" || kpi2.DroppedEventsCount != 42 || !strings.Contains(kpi2.StatusReasonZH, "遺失") {
		t.Fatalf("expected red (dropped=42), got %+v", kpi2)
	}
}

func fetchKPI(t *testing.T, env *testEnv) model.DashboardKPI {
	t.Helper()
	rec := doReq(env.server.Handler(), http.MethodGet, "/api/dashboard", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d", rec.Code)
	}
	var kpi model.DashboardKPI
	if err := json.Unmarshal(rec.Body.Bytes(), &kpi); err != nil {
		t.Fatalf("decode kpi: %v", err)
	}
	return kpi
}

func TestEventsPresetDetailXSSAndCSVExport(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, nil)
	now := model.FormatUTC(time.Now().UTC())

	xssPayload := `<script>alert(1)</script>`
	events := []*model.SyslogEvent{
		{
			ReceivedAt: now, EventTime: now, SourceIP: "10.0.0.1", SourceHost: "dc01",
			Vendor: model.VendorMicrosoft, Product: model.ProductWindowsServer,
			SummaryZH: "登入失敗 " + xssPayload, RiskLevelZH: model.RiskWarning, CategoryZH: model.CatLogin,
			UserName: `=CMD|' /C calc'!A0`, RawMessage: `+1+1`,
		},
		{
			ReceivedAt: now, EventTime: now, SourceIP: "10.0.0.2", SourceHost: "fw01",
			Vendor: model.VendorFortinet, Product: model.ProductFortiGate,
			SummaryZH: "-2+3 攔截異常流量", RiskLevelZH: model.RiskNotice, CategoryZH: model.CatSecurityBlock,
			Action: "deny", SrcIP: "203.0.113.5", RawMessage: `@SUM(A1)`,
		},
		{
			ReceivedAt: now, EventTime: now, SourceIP: "10.0.0.3", SourceHost: "sw01",
			Vendor: model.VendorZyXEL, Product: model.ProductSwitch,
			SummaryZH: "一般連線", RiskLevelZH: model.RiskNormal, CategoryZH: model.CatNetwork,
			RawMessage: "normal traffic",
		},
	}
	if err := env.store.Events.InsertBatch(ctx, events); err != nil {
		t.Fatalf("insert batch: %v", err)
	}

	// Preset=important excludes RiskNormal
	rec := doReq(env.server.Handler(), http.MethodGet, "/api/events?preset=important", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("events status=%d", rec.Code)
	}
	var list eventListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if list.Total != 2 || len(list.Items) != 2 {
		t.Fatalf("preset=important got total=%d len=%d, want 2", list.Total, len(list.Items))
	}

	// Preset=login
	recLogin := doReq(env.server.Handler(), http.MethodGet, "/api/events?preset=login", nil)
	_ = json.Unmarshal(recLogin.Body.Bytes(), &list)
	if list.Total != 1 || list.Items[0].CategoryZH != model.CatLogin {
		t.Fatalf("preset=login unexpected: %+v", list)
	}

	// Preset=important with explicit risk=正常 must not apply OnlyImportant intersection.
	recNorm := doReq(env.server.Handler(), http.MethodGet, "/api/events?preset=important&risk=正常", nil)
	_ = json.Unmarshal(recNorm.Body.Bytes(), &list)
	if list.Total != 1 || list.Items[0].RiskLevelZH != model.RiskNormal {
		t.Fatalf("preset=important&risk=正常 unexpected: %+v", list)
	}

	// Preset=important with parse_error=1 must return parse-error rows even when risk is 正常.
	_ = env.store.Events.InsertBatch(ctx, []*model.SyslogEvent{{
		ReceivedAt: now, EventTime: now, SourceIP: "10.0.0.4", SourceHost: "unknown",
		Vendor: model.VendorUnknown, Product: model.ProductUnknown, ParseError: true,
		SummaryZH: "無法解析的原始日誌", RiskLevelZH: model.RiskNormal, CategoryZH: model.CatOther,
		RawMessage: "garbage no pri",
	}})
	recPE := doReq(env.server.Handler(), http.MethodGet, "/api/events?preset=important&parse_error=1", nil)
	_ = json.Unmarshal(recPE.Body.Bytes(), &list)
	if list.Total != 1 || !list.Items[0].ParseError {
		t.Fatalf("preset=important&parse_error=1 unexpected: %+v", list)
	}

	// Detail 200 with XSS safely JSON-encoded & CSP header present
	det := doReq(env.server.Handler(), http.MethodGet, "/api/events/1", nil)
	if det.Code != http.StatusOK {
		t.Fatalf("detail status=%d, want 200", det.Code)
	}
	if got := det.Header().Get("Content-Security-Policy"); !strings.Contains(got, "script-src 'self'") {
		t.Fatalf("missing/weak CSP header: %q", got)
	}
	if !strings.Contains(det.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected content-type: %q", det.Header().Get("Content-Type"))
	}
	var ev model.SyslogEvent
	if err := json.Unmarshal(det.Body.Bytes(), &ev); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if !strings.Contains(ev.SummaryZH, xssPayload) {
		t.Fatalf("expected raw XSS string preserved in JSON, got %q", ev.SummaryZH)
	}

	// Detail 404 & 400
	if r404 := doReq(env.server.Handler(), http.MethodGet, "/api/events/9999", nil); r404.Code != http.StatusNotFound {
		t.Fatalf("missing event status=%d, want 404", r404.Code)
	}
	if r400 := doReq(env.server.Handler(), http.MethodGet, "/api/events/abc", nil); r400.Code != http.StatusBadRequest {
		t.Fatalf("invalid id status=%d, want 400", r400.Code)
	}

	// CSV export: UTF-8 BOM + CSV Injection neutralization
	csvRec := doReq(env.server.Handler(), http.MethodGet, "/api/events/export.csv?preset=important", nil)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("csv status=%d, want 200", csvRec.Code)
	}
	raw := csvRec.Body.Bytes()
	if len(raw) < 3 || raw[0] != 0xEF || raw[1] != 0xBB || raw[2] != 0xBF {
		t.Fatalf("CSV missing UTF-8 BOM")
	}
	if !strings.Contains(csvRec.Header().Get("Content-Disposition"), "syslog-events.csv") {
		t.Fatalf("unexpected Content-Disposition: %q", csvRec.Header().Get("Content-Disposition"))
	}
	rows, err := csv.NewReader(bytes.NewReader(raw[3:])).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 3 { // header + 2 rows
		t.Fatalf("csv rows=%d, want 3", len(rows))
	}
	joined := csvRec.Body.String()
	for _, want := range []string{`'=CMD|`, `'+1+1`, `'-2+3 攔截異常流量`, `'@SUM(A1)`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("CSV missing escaped formula %q in:\n%s", want, joined)
		}
	}
}

func TestArchiveDownloadPathTraversalAndVerify(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, nil)

	// Valid archive file
	validRel := "2026-01-01/10.0.0.1.jsonl.gz"
	validAbs := filepath.Join(env.archDir, filepath.FromSlash(validRel))
	if err := os.MkdirAll(filepath.Dir(validAbs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(validAbs, []byte("gzip-bytes"), 0o644); err != nil {
		t.Fatalf("write valid archive: %v", err)
	}
	idValid, err := env.store.Archives.Insert(ctx, &model.ArchiveRecord{
		ArchiveDate: "2026-01-01", SourceIP: "10.0.0.1", RelPath: validRel,
		EventCount: 10, SizeBytes: 10, SHA256Hash: "abc123",
	})
	if err != nil {
		t.Fatalf("insert valid archive: %v", err)
	}

	// Malicious traversal archive record
	idEvil, err := env.store.Archives.Insert(ctx, &model.ArchiveRecord{
		ArchiveDate: "2026-01-01", SourceIP: "10.0.0.2", RelPath: "../../etc/passwd",
		EventCount: 1, SizeBytes: 1, SHA256Hash: "deadbeef",
	})
	if err != nil {
		t.Fatalf("insert evil archive: %v", err)
	}

	// Traversal rejected with 403
	evilRec := doReq(env.server.Handler(), http.MethodGet, "/api/archives/"+itoa(idEvil)+"/download", nil)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("traversal download status=%d, want 403", evilRec.Code)
	}

	// Valid download returns 200 application/gzip
	okRec := doReq(env.server.Handler(), http.MethodGet, "/api/archives/"+itoa(idValid)+"/download", nil)
	if okRec.Code != http.StatusOK || okRec.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("valid download status=%d ct=%q", okRec.Code, okRec.Header().Get("Content-Type"))
	}

	// Verify updates DB
	verRec := doReq(env.server.Handler(), http.MethodPost, "/api/archives/"+itoa(idValid)+"/verify", nil)
	if verRec.Code != http.StatusOK {
		t.Fatalf("verify status=%d, want 200", verRec.Code)
	}
	updated, err := env.store.Archives.Get(ctx, idValid)
	if err != nil || updated.VerifyStatus != "ok" {
		t.Fatalf("expected verify_status=ok, got %+v err=%v", updated, err)
	}

	// Manual archive run
	runRec := doReq(env.server.Handler(), http.MethodPost, "/api/archives/run", nil)
	if runRec.Code != http.StatusOK || !strings.Contains(runRec.Body.String(), `"archived_count":5`) {
		t.Fatalf("run archive unexpected: status=%d body=%s", runRec.Code, runRec.Body.String())
	}
}

func TestAlertRulesCRUDReloadAndSettingsSanitization(t *testing.T) {
	env := newTestEnv(t, func(c *config.Config) {
		c.Secrets.SMTPPassword = "TOP-SECRET-SMTP-PASSWORD"
		c.Secrets.WebhookURL = "https://hooks.example.com/secret-token-url"
		c.Secrets.WebhookToken = "TOP-SECRET-BEARER"
		c.Alert.SMTPHost = "smtp.corp.local"
		c.Alert.SMTPTo = []string{"sec@corp.local"}
	})

	// Create rule -> calls ReloadRules
	create := doReq(env.server.Handler(), http.MethodPost, "/api/alerts/rules", map[string]any{
		"name": "測試規則", "enabled": true, "rule_type": "risk_level", "match_risk_level_zh": "危險",
		"threshold_count": 1, "window_sec": 60, "cooldown_sec": 120, "notify_email": true,
	})
	if create.Code != http.StatusCreated {
		t.Fatalf("create rule status=%d body=%s", create.Code, create.Body.String())
	}
	var rule model.AlertRule
	_ = json.Unmarshal(create.Body.Bytes(), &rule)

	// Update rule
	rule.Name = "更新後規則"
	upd := doReq(env.server.Handler(), http.MethodPut, "/api/alerts/rules/"+itoa(rule.ID), rule)
	if upd.Code != http.StatusOK {
		t.Fatalf("update rule status=%d", upd.Code)
	}

	// Delete rule
	del := doReq(env.server.Handler(), http.MethodDelete, "/api/alerts/rules/"+itoa(rule.ID), nil)
	if del.Code != http.StatusOK {
		t.Fatalf("delete rule status=%d", del.Code)
	}

	if env.alerts.reloadCount != 3 {
		t.Fatalf("reloadCount=%d, want 3", env.alerts.reloadCount)
	}

	// Test alert dispatch
	ta := doReq(env.server.Handler(), http.MethodPost, "/api/alerts/test", map[string]string{
		"channel": "webhook", "template": "teams",
	})
	if ta.Code != http.StatusOK || env.alerts.lastChannel != "webhook" || env.alerts.lastTpl != "teams" {
		t.Fatalf("test alert unexpected: status=%d ch=%q tpl=%q", ta.Code, env.alerts.lastChannel, env.alerts.lastTpl)
	}

	// Settings clamps retention_days and never leaks secrets
	putSet := doReq(env.server.Handler(), http.MethodPut, "/api/settings", map[string]any{
		"retention_days": 999, "max_archive_mb": 4096, "default_webhook_template": "slack",
	})
	if putSet.Code != http.StatusOK {
		t.Fatalf("put settings status=%d body=%s", putSet.Code, putSet.Body.String())
	}
	body := putSet.Body.String()
	for _, secret := range []string{"TOP-SECRET-SMTP-PASSWORD", "secret-token-url", "TOP-SECRET-BEARER", env.cfg.Secrets.SessionSecret} {
		if strings.Contains(body, secret) {
			t.Fatalf("settings response leaked secret %q!", secret)
		}
	}
	var setResp settingsResponse
	_ = json.Unmarshal(putSet.Body.Bytes(), &setResp)
	if setResp.RetentionDays != config.MaxRetentionDays || !setResp.SMTPConfigured || !setResp.WebhookConfigured {
		t.Fatalf("unexpected settings response: %+v", setResp)
	}
}

func TestStreamHubSSELiveEvent(t *testing.T) {
	env := newTestEnv(t, nil)
	ts := httptest.NewServer(env.server.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect stream: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %q", resp.Header.Get("Content-Type"))
	}

	reader := bufio.NewReader(resp.Body)
	// Read initial ": connected" line so client is registered before publishing.
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "connected") {
		t.Fatalf("initial SSE line=%q err=%v", line, err)
	}

	env.server.StreamHub().OnEvent(&model.SyslogEvent{
		ID: 99, SourceIP: "192.168.10.5", SummaryZH: "即時測試事件", RiskLevelZH: model.RiskWarning,
	})

	var found bool
	for i := 0; i < 10; i++ {
		l, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(l, "data: ") && strings.Contains(l, "即時測試事件") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("did not receive live SSE event")
	}
}

func TestStaticAssetsAndXSSStaticCheck(t *testing.T) {
	env := newTestEnv(t, nil)

	// Serve index.html
	idx := doReq(env.server.Handler(), http.MethodGet, "/", nil)
	if idx.Code != http.StatusOK || !strings.Contains(idx.Body.String(), "SyslogGuard") {
		t.Fatalf("index.html unexpected: status=%d", idx.Code)
	}
	if strings.Contains(idx.Body.String(), "onclick=") || strings.Contains(idx.Body.String(), "style=") {
		t.Fatalf("index.html must not contain inline onclick or style attributes under strict CSP")
	}

	// Serve app.js and verify zero innerHTML / outerHTML / document.write usage
	js := doReq(env.server.Handler(), http.MethodGet, "/app.js", nil)
	if js.Code != http.StatusOK {
		t.Fatalf("app.js status=%d", js.Code)
	}
	jsText := js.Body.String()
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(jsText, banned) {
			t.Fatalf("app.js must not use %q (XSS prevention)", banned)
		}
	}
	if !strings.Contains(jsText, `"tampered"`) {
		t.Fatalf("app.js verifyStatusLabel must handle \"tampered\" archive status")
	}

	// Serve style.css and favicon.ico
	if rec := doReq(env.server.Handler(), http.MethodGet, "/style.css", nil); rec.Code != http.StatusOK {
		t.Fatalf("style.css status=%d", rec.Code)
	}
	if rec := doReq(env.server.Handler(), http.MethodGet, "/favicon.ico", nil); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("favicon.ico status=%d len=%d", rec.Code, rec.Body.Len())
	}
}

func TestEscapeCSVCell(t *testing.T) {
	cases := map[string]string{
		"":              "",
		"normal text":   "normal text",
		"=CMD|' /C calc": "'=CMD|' /C calc",
		"+1+1":          "'+1+1",
		"-2+3":          "'-2+3",
		"@SUM(A1)":      "'@SUM(A1)",
		"\t=1+1":        "'\t=1+1",
		"\r=1+1":        "'\r=1+1",
		"  =1+1":        "'  =1+1",
	}
	for in, want := range cases {
		if got := EscapeCSVCell(in); got != want {
			t.Errorf("EscapeCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func itoa(n int64) string {
	return string(bytes.TrimSpace(mustJSON(n)))
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
