package web

import (
	"database/sql"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
)

const (
	settingKeyRetentionDays  = "retention_days"
	settingKeyMaxArchiveMB   = "max_archive_mb"
	settingKeyWebhookTpl     = "default_webhook_template"
	defaultAlertHistoryLimit = 100
	maxAlertHistoryLimit     = 500
	defaultArchiveListLimit  = 100
	maxArchiveListLimit      = 500
)

var allowedWebhookTemplates = map[string]bool{
	"generic": true,
	"teams":   true,
	"slack":   true,
	"line":    true,
	"discord": true,
}

type updateDeviceRequest struct {
	DisplayName         string `json:"display_name"`
	HeartbeatTimeoutSec int    `json:"heartbeat_timeout_sec"`
	Muted               bool   `json:"muted"`
}

type testAlertRequest struct {
	Channel  string `json:"channel"`
	Template string `json:"template"`
}

type settingsResponse struct {
	RetentionDays          int    `json:"retention_days"`
	MaxArchiveMB           int    `json:"max_archive_mb"`
	DefaultWebhookTemplate string `json:"default_webhook_template"`
	SMTPConfigured         bool   `json:"smtp_configured"`
	WebhookConfigured      bool   `json:"webhook_configured"`
	AuthEnabled            bool   `json:"auth_enabled"`
	InsecureLANWarning     bool   `json:"insecure_lan_warning"`
	ListenAddr             string `json:"listen_addr"`
}

type updateSettingsRequest struct {
	RetentionDays          int    `json:"retention_days"`
	MaxArchiveMB           int    `json:"max_archive_mb"`
	DefaultWebhookTemplate string `json:"default_webhook_template"`
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.Devices.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取設備清單失敗")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": devices})
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	if net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "無效的設備 IP 位址")
		return
	}

	var req updateDeviceRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if len([]rune(req.DisplayName)) > 80 {
		writeError(w, http.StatusBadRequest, "設備名稱不可超過 80 字元")
		return
	}
	if req.HeartbeatTimeoutSec == 0 {
		req.HeartbeatTimeoutSec = 300
	}
	if req.HeartbeatTimeoutSec < 30 || req.HeartbeatTimeoutSec > 86400 {
		writeError(w, http.StatusBadRequest, "離線逾時秒數必須介於 30 至 86400 秒")
		return
	}

	if err := s.store.Devices.UpdateMeta(r.Context(), ip, req.DisplayName, req.HeartbeatTimeoutSec, req.Muted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的設備")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新設備設定失敗")
		return
	}

	updated, err := s.store.Devices.Get(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取更新後的設備資料失敗")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.Alerts.ListRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取告警規則失敗")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	var rule model.AlertRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}
	if err := normalizeAndValidateAlertRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule.ID = 0

	id, err := s.store.Alerts.CreateRule(r.Context(), &rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "新增告警規則失敗")
		return
	}
	rule.ID = id

	if s.alerts != nil {
		if err := s.alerts.ReloadRules(r.Context()); err != nil {
			log.Printf("web: reload alert rules after create failed: %v", err)
		}
	}

	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "無效的規則編號")
		return
	}

	var rule model.AlertRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}
	if err := normalizeAndValidateAlertRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule.ID = id

	if err := s.store.Alerts.UpdateRule(r.Context(), &rule); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的告警規則")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新告警規則失敗")
		return
	}

	if s.alerts != nil {
		if err := s.alerts.ReloadRules(r.Context()); err != nil {
			log.Printf("web: reload alert rules after update failed: %v", err)
		}
	}

	updated, err := s.store.Alerts.GetRule(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusOK, rule)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "無效的規則編號")
		return
	}

	if err := s.store.Alerts.DeleteRule(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的告警規則")
			return
		}
		writeError(w, http.StatusInternalServerError, "刪除告警規則失敗")
		return
	}

	if s.alerts != nil {
		if err := s.alerts.ReloadRules(r.Context()); err != nil {
			log.Printf("web: reload alert rules after delete failed: %v", err)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func normalizeAndValidateAlertRule(rule *model.AlertRule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	rule.RuleType = strings.TrimSpace(rule.RuleType)
	rule.MatchVendor = strings.TrimSpace(rule.MatchVendor)
	rule.MatchCategoryZH = strings.TrimSpace(rule.MatchCategoryZH)
	rule.MatchRiskLevelZH = strings.TrimSpace(rule.MatchRiskLevelZH)
	rule.MatchEventID = strings.TrimSpace(rule.MatchEventID)
	rule.MatchAction = strings.TrimSpace(rule.MatchAction)
	rule.GroupBy = strings.TrimSpace(rule.GroupBy)
	rule.WebhookTemplate = strings.ToLower(strings.TrimSpace(rule.WebhookTemplate))

	if rule.Name == "" {
		return errors.New("規則名稱不可為空白")
	}
	if rule.RuleType == "" {
		return errors.New("規則類型不可為空白")
	}
	if rule.ThresholdCount <= 0 {
		rule.ThresholdCount = 1
	}
	if rule.WindowSec <= 0 {
		rule.WindowSec = 60
	}
	if rule.CooldownSec < 0 {
		rule.CooldownSec = 300
	}
	if rule.WebhookTemplate != "" && !allowedWebhookTemplates[rule.WebhookTemplate] {
		return errors.New("不支援的 Webhook 範本")
	}
	return nil
}

func (s *Server) handleListAlertHistory(w http.ResponseWriter, r *http.Request) {
	limit := parseClampedLimit(r.URL.Query().Get("limit"), defaultAlertHistoryLimit, maxAlertHistoryLimit)
	history, err := s.store.Alerts.ListHistory(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取告警歷史紀錄失敗")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": history})
}

func (s *Server) handleTestAlert(w http.ResponseWriter, r *http.Request) {
	if s.alerts == nil {
		writeError(w, http.StatusServiceUnavailable, "告警服務尚未啟用")
		return
	}

	var req testAlertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}
	channel := strings.ToLower(strings.TrimSpace(req.Channel))
	if channel != "email" && channel != "webhook" {
		writeError(w, http.StatusBadRequest, "測試通道僅支援 email 或 webhook")
		return
	}
	template := strings.ToLower(strings.TrimSpace(req.Template))
	if template == "" {
		template = s.currentWebhookTemplate()
	}
	if channel == "webhook" && !allowedWebhookTemplates[template] {
		writeError(w, http.StatusBadRequest, "不支援的 Webhook 範本")
		return
	}

	if err := s.alerts.SendTestNotification(r.Context(), channel, template); err != nil {
		writeError(w, http.StatusBadGateway, "發送測試通知失敗："+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"channel":  channel,
		"template": template,
	})
}

func (s *Server) handleListArchives(w http.ResponseWriter, r *http.Request) {
	limit := parseClampedLimit(r.URL.Query().Get("limit"), defaultArchiveListLimit, maxArchiveListLimit)
	records, err := s.store.Archives.List(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取歸檔清單失敗")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": records})
}

func (s *Server) handleVerifyArchive(w http.ResponseWriter, r *http.Request) {
	if s.archives == nil {
		writeError(w, http.StatusServiceUnavailable, "歸檔服務尚未啟用")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "無效的歸檔編號")
		return
	}

	rec, err := s.store.Archives.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的歸檔紀錄")
			return
		}
		writeError(w, http.StatusInternalServerError, "讀取歸檔紀錄失敗")
		return
	}

	status, actualHash, err := s.archives.VerifyRecord(r.Context(), *rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "驗證歸檔雜湊失敗："+err.Error())
		return
	}

	verifiedAt := model.FormatUTC(time.Now().UTC())
	if status != "" {
		_ = s.store.Archives.UpdateVerifyStatus(r.Context(), id, status, verifiedAt)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":               id,
		"status":           status,
		"verify_status":    status,
		"actual_hash":      actualHash,
		"expected_hash":    rec.SHA256Hash,
		"last_verified_at": verifiedAt,
	})
}

func (s *Server) handleDownloadArchive(w http.ResponseWriter, r *http.Request) {
	if s.archives == nil {
		writeError(w, http.StatusServiceUnavailable, "歸檔服務尚未啟用")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "無效的歸檔編號")
		return
	}

	rec, err := s.store.Archives.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的歸檔紀錄")
			return
		}
		writeError(w, http.StatusInternalServerError, "讀取歸檔紀錄失敗")
		return
	}

	absPath, err := s.archives.ResolveArchivePath(rec.RelPath)
	if err != nil {
		writeError(w, http.StatusForbidden, "無效的歸檔檔案路徑")
		return
	}

	f, err := os.Open(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "歸檔檔案已不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "開啟歸檔檔案失敗")
		return
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		writeError(w, http.StatusForbidden, "無法下載非一般檔案")
		return
	}

	filename := sanitizeDownloadFilename(filepath.Base(absPath))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleRunArchive(w http.ResponseWriter, r *http.Request) {
	if s.archives == nil {
		writeError(w, http.StatusServiceUnavailable, "歸檔服務尚未啟用")
		return
	}

	count, err := s.archives.RunOnce(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "執行歸檔失敗："+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"archived_count": count,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	stored, err := s.store.Settings.GetAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取系統設定失敗")
		return
	}

	s.mu.RLock()
	retentionDays := s.cfg.Storage.RetentionDays
	maxArchiveMB := s.cfg.Storage.MaxArchiveMB
	webhookTpl := s.cfg.Alert.DefaultWebhookTemplate
	s.mu.RUnlock()

	if v, ok := stored[settingKeyRetentionDays]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			retentionDays = n
		}
	}
	retentionDays = clampRetentionDays(retentionDays)

	if v, ok := stored[settingKeyMaxArchiveMB]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			maxArchiveMB = n
		}
	}
	if v, ok := stored[settingKeyWebhookTpl]; ok {
		t := strings.ToLower(strings.TrimSpace(v))
		if allowedWebhookTemplates[t] {
			webhookTpl = t
		}
	}
	if webhookTpl == "" {
		webhookTpl = "generic"
	}

	smtpConfigured := strings.TrimSpace(s.cfg.Alert.SMTPHost) != "" && len(s.cfg.Alert.SMTPTo) > 0
	webhookConfigured := strings.TrimSpace(s.cfg.Secrets.WebhookURL) != ""

	writeJSON(w, http.StatusOK, settingsResponse{
		RetentionDays:          retentionDays,
		MaxArchiveMB:           maxArchiveMB,
		DefaultWebhookTemplate: webhookTpl,
		SMTPConfigured:         smtpConfigured,
		WebhookConfigured:      webhookConfigured,
		AuthEnabled:            s.cfg.AuthEnabled(),
		InsecureLANWarning:     s.cfg.InsecureLANWarning(),
		ListenAddr:             s.cfg.Server.ListenAddr,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req updateSettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}

	retentionDays := clampRetentionDays(req.RetentionDays)
	if req.MaxArchiveMB <= 0 {
		writeError(w, http.StatusBadRequest, "歸檔容量上限必須大於 0 MB")
		return
	}
	webhookTpl := strings.ToLower(strings.TrimSpace(req.DefaultWebhookTemplate))
	if webhookTpl == "" {
		webhookTpl = "generic"
	}
	if !allowedWebhookTemplates[webhookTpl] {
		writeError(w, http.StatusBadRequest, "不支援的預設 Webhook 範本")
		return
	}

	ctx := r.Context()
	if err := s.store.Settings.Set(ctx, settingKeyRetentionDays, strconv.Itoa(retentionDays)); err != nil {
		writeError(w, http.StatusInternalServerError, "儲存保留天數失敗")
		return
	}
	if err := s.store.Settings.Set(ctx, settingKeyMaxArchiveMB, strconv.Itoa(req.MaxArchiveMB)); err != nil {
		writeError(w, http.StatusInternalServerError, "儲存歸檔容量上限失敗")
		return
	}
	if err := s.store.Settings.Set(ctx, settingKeyWebhookTpl, webhookTpl); err != nil {
		writeError(w, http.StatusInternalServerError, "儲存 Webhook 範本失敗")
		return
	}

	s.mu.Lock()
	s.cfg.Storage.RetentionDays = retentionDays
	s.cfg.Storage.MaxArchiveMB = req.MaxArchiveMB
	s.cfg.Alert.DefaultWebhookTemplate = webhookTpl
	s.mu.Unlock()

	s.handleGetSettings(w, r)
}

func (s *Server) currentWebhookTemplate() string {
	s.mu.RLock()
	tpl := strings.ToLower(strings.TrimSpace(s.cfg.Alert.DefaultWebhookTemplate))
	s.mu.RUnlock()
	if allowedWebhookTemplates[tpl] {
		return tpl
	}
	return "generic"
}

func clampRetentionDays(days int) int {
	if days < config.MinRetentionDays {
		return config.MinRetentionDays
	}
	if days > config.MaxRetentionDays {
		return config.MaxRetentionDays
	}
	return days
}

func parseClampedLimit(raw string, def, max int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func sanitizeDownloadFilename(name string) string {
	r := strings.NewReplacer(`"`, "", "\r", "", "\n", "", `\`, "", "/", "")
	clean := strings.TrimSpace(r.Replace(name))
	if clean == "" || clean == "." || clean == ".." {
		return "archive.jsonl.gz"
	}
	return clean
}
