package alert

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

const (
	defaultMaxGroupKeys    = 4096
	defaultMaxCooldownKeys = 4096
	defaultNotifyQueueSize = 256
	defaultNotifyWorkers   = 2
)

type cooldownState struct {
	lastSent   time.Time
	suppressed int
}

type notifyJob struct {
	history         model.AlertHistory
	notifyEmail     bool
	notifyWebhook   bool
	webhookTemplate string
}

// Engine evaluates alert rules against incoming syslog events, enforces
// sliding-window frequency thresholds and cooldown throttling, and dispatches
// notifications asynchronously without blocking the ingestion pipeline.
type Engine struct {
	cfg     config.AlertConfig
	secrets config.SecretsConfig
	store   *storage.Store

	rulesMu sync.RWMutex
	rules   []model.AlertRule

	stateMu         sync.Mutex
	freqWindows     map[int64]map[string][]time.Time
	cooldowns       map[string]*cooldownState
	maxGroupKeys    int
	maxCooldownKeys int
	nowFunc         func() time.Time

	lifecycleMu sync.Mutex
	notifyCh    chan notifyJob
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	started     bool
}

// NewEngine constructs an alert Engine configured with AlertConfig, SecretsConfig, and Store.
func NewEngine(cfg config.AlertConfig, secrets config.SecretsConfig, store *storage.Store) *Engine {
	return &Engine{
		cfg:             cfg,
		secrets:         secrets,
		store:           store,
		freqWindows:     make(map[int64]map[string][]time.Time),
		cooldowns:       make(map[string]*cooldownState),
		maxGroupKeys:    defaultMaxGroupKeys,
		maxCooldownKeys: defaultMaxCooldownKeys,
		nowFunc:         time.Now,
	}
}

// Start loads enabled rules from storage and starts asynchronous notification workers.
func (e *Engine) Start(ctx context.Context) error {
	if err := e.ReloadRules(ctx); err != nil {
		return err
	}

	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	if e.started {
		return nil
	}

	_, e.cancel = context.WithCancel(context.Background())
	e.notifyCh = make(chan notifyJob, defaultNotifyQueueSize)
	e.started = true

	for i := 0; i < defaultNotifyWorkers; i++ {
		e.wg.Add(1)
		go e.workerLoop(e.notifyCh)
	}
	return nil
}

// Stop stops the notification workers and waits for queued notifications to drain.
func (e *Engine) Stop() {
	e.lifecycleMu.Lock()
	if !e.started {
		e.lifecycleMu.Unlock()
		return
	}
	ch := e.notifyCh
	cancel := e.cancel
	e.started = false
	e.notifyCh = nil
	e.cancel = nil
	e.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ch != nil {
		close(ch)
	}
	e.wg.Wait()
}

func (e *Engine) workerLoop(ch <-chan notifyJob) {
	defer e.wg.Done()
	for job := range ch {
		ctx, cancel := context.WithTimeout(context.Background(), e.jobTimeout())
		e.deliverJob(ctx, job)
		cancel()
	}
}

func (e *Engine) jobTimeout() time.Duration {
	maxSec := e.cfg.SMTPTimeoutSec
	if e.cfg.WebhookTimeoutSec > maxSec {
		maxSec = e.cfg.WebhookTimeoutSec
	}
	if maxSec <= 0 {
		maxSec = 10
	}
	return time.Duration(maxSec*2+5) * time.Second
}

// ReloadRules refreshes the in-memory alert rule list from storage.
func (e *Engine) ReloadRules(ctx context.Context) error {
	if e.store == nil || e.store.Alerts == nil {
		return nil
	}
	rules, err := e.store.Alerts.ListRules(ctx)
	if err != nil {
		return fmt.Errorf("alert: reload rules: %w", err)
	}
	copied := make([]model.AlertRule, len(rules))
	copy(copied, rules)

	e.rulesMu.Lock()
	e.rules = copied
	e.rulesMu.Unlock()
	return nil
}

// OnEvent evaluates enabled risk_level and frequency alert rules against ev.
// It implements ingest.EventObserver and never performs blocking I/O or waits on full channels.
func (e *Engine) OnEvent(ev *model.SyslogEvent) {
	if ev == nil {
		return
	}

	e.rulesMu.RLock()
	rules := e.rules
	e.rulesMu.RUnlock()
	if len(rules) == 0 {
		return
	}

	now := e.nowFunc().UTC()

	for i := range rules {
		rule := rules[i]
		if !rule.Enabled {
			continue
		}
		if rule.RuleType != "risk_level" && rule.RuleType != "frequency" && rule.RuleType != "event_id" {
			continue
		}
		if !matchRuleCriteria(rule, ev) {
			continue
		}

		groupKey := eventGroupKey(rule.GroupBy, ev)
		if !e.shouldTrigger(rule, groupKey, now) {
			continue
		}

		dedupKey := fmt.Sprintf("rule:%d:%s", rule.ID, groupKey)
		fire, suppressed := e.checkCooldown(dedupKey, rule.CooldownSec, now)
		if !fire {
			continue
		}

		title := rule.Name
		if title == "" {
			title = "系統安全告警"
		}
		msg := buildEventAlertMessage(rule, ev, groupKey, suppressed)
		risk := ev.RiskLevelZH
		if risk == "" {
			risk = rule.MatchRiskLevelZH
		}
		if risk == "" {
			risk = model.RiskWarning
		}

		ruleID := rule.ID
		tpl := rule.WebhookTemplate
		if strings.TrimSpace(tpl) == "" {
			tpl = e.cfg.DefaultWebhookTemplate
		}

		job := notifyJob{
			history: model.AlertHistory{
				RuleID:          &ruleID,
				RuleName:        rule.Name,
				DedupKey:        dedupKey,
				RiskLevelZH:     risk,
				TitleZH:         title,
				MessageZH:       msg,
				SuppressedCount: suppressed,
				TriggeredAt:     model.FormatUTC(now),
			},
			notifyEmail:     rule.NotifyEmail,
			notifyWebhook:   rule.NotifyWebhook,
			webhookTemplate: normalizeWebhookTemplate(tpl),
		}
		e.enqueueNonBlocking(job)
	}
}

// NotifyOffline emits an offline device alert using enabled heartbeat_offline rules
// (or a default UI warning when no heartbeat rule is configured).
func (e *Engine) NotifyOffline(ctx context.Context, dev model.Device) {
	now := e.nowFunc().UTC()

	e.rulesMu.RLock()
	var offlineRules []model.AlertRule
	for _, r := range e.rules {
		if r.Enabled && r.RuleType == "heartbeat_offline" {
			offlineRules = append(offlineRules, r)
		}
	}
	e.rulesMu.RUnlock()

	devLabel := dev.DisplayName
	if devLabel == "" {
		devLabel = dev.Hostname
	}
	if devLabel == "" {
		devLabel = dev.SourceIP
	}

	if len(offlineRules) == 0 {
		dedupKey := "heartbeat:" + dev.SourceIP
		fire, suppressed := e.checkCooldown(dedupKey, 1800, now)
		if !fire {
			return
		}
		msg := fmt.Sprintf("設備 %s（%s）已超過心跳逾時門檻（%d 秒），最後回報時間 (UTC)：%s。",
			devLabel, dev.SourceIP, dev.HeartbeatTimeoutSec, dev.LastSeen)
		if suppressed > 0 {
			msg += fmt.Sprintf("（冷卻期間已合併抑制 %d 筆相似事件）", suppressed)
		}
		job := notifyJob{
			history: model.AlertHistory{
				RuleName:        "設備失聯提醒",
				DedupKey:        dedupKey,
				RiskLevelZH:     model.RiskWarning,
				TitleZH:         fmt.Sprintf("設備失聯：%s", devLabel),
				MessageZH:       msg,
				SuppressedCount: suppressed,
				TriggeredAt:     model.FormatUTC(now),
			},
		}
		e.dispatchOrDeliver(ctx, job)
		return
	}

	for _, rule := range offlineRules {
		dedupKey := fmt.Sprintf("rule:%d:%s", rule.ID, dev.SourceIP)
		fire, suppressed := e.checkCooldown(dedupKey, rule.CooldownSec, now)
		if !fire {
			continue
		}
		msg := fmt.Sprintf("設備 %s（%s）已超過心跳逾時門檻（%d 秒），最後回報時間 (UTC)：%s。",
			devLabel, dev.SourceIP, dev.HeartbeatTimeoutSec, dev.LastSeen)
		if suppressed > 0 {
			msg += fmt.Sprintf("（冷卻期間已合併抑制 %d 筆相似事件）", suppressed)
		}
		ruleID := rule.ID
		tpl := rule.WebhookTemplate
		if strings.TrimSpace(tpl) == "" {
			tpl = e.cfg.DefaultWebhookTemplate
		}
		job := notifyJob{
			history: model.AlertHistory{
				RuleID:          &ruleID,
				RuleName:        rule.Name,
				DedupKey:        dedupKey,
				RiskLevelZH:     model.RiskWarning,
				TitleZH:         fmt.Sprintf("%s：%s", rule.Name, devLabel),
				MessageZH:       msg,
				SuppressedCount: suppressed,
				TriggeredAt:     model.FormatUTC(now),
			},
			notifyEmail:     rule.NotifyEmail,
			notifyWebhook:   rule.NotifyWebhook,
			webhookTemplate: normalizeWebhookTemplate(tpl),
		}
		e.dispatchOrDeliver(ctx, job)
	}
}

// SendTestNotification sends a test alert via "email" or "webhook".
// For webhook, template may be "generic", "teams", "slack", "discord", or "line".
func (e *Engine) SendTestNotification(ctx context.Context, channel, template string) error {
	nowStr := model.FormatUTC(e.nowFunc().UTC())
	switch strings.ToLower(strings.TrimSpace(channel)) {
	case "email":
		subject := "【SyslogGuard 測試通知】Email 告警通道連線測試"
		body := fmt.Sprintf("這是一封來自 SyslogGuard 日誌守衛的測試告警郵件。\n\n測試時間 (UTC)：%s\n若您收到此信件，代表 SMTP 通知設定運作正常。", nowStr)
		return sendSMTP(ctx, e.cfg, e.secrets, subject, body)

	case "webhook":
		tpl := strings.TrimSpace(template)
		if tpl == "" {
			tpl = e.cfg.DefaultWebhookTemplate
		}
		p := WebhookPayload{
			Title:           "【SyslogGuard 測試通知】Webhook 告警通道連線測試",
			Message:         "這是一則來自 SyslogGuard 日誌守衛的測試告警訊息，代表 Webhook 通知設定運作正常。",
			RiskLevel:       model.RiskNotice,
			RuleName:        "手動測試通知",
			SuppressedCount: 0,
			TriggeredAt:     nowStr,
		}
		return sendWebhook(ctx, e.cfg, e.secrets, tpl, p)

	default:
		return fmt.Errorf("不支援的通知通道 %q（僅支援 email 或 webhook）", channel)
	}
}

func (e *Engine) enqueueNonBlocking(job notifyJob) {
	e.lifecycleMu.Lock()
	ch := e.notifyCh
	started := e.started
	e.lifecycleMu.Unlock()

	if !started || ch == nil {
		return
	}
	select {
	case ch <- job:
	default:
		// Drop notification rather than ever blocking the ingest pipeline.
	}
}

func (e *Engine) dispatchOrDeliver(ctx context.Context, job notifyJob) {
	e.lifecycleMu.Lock()
	ch := e.notifyCh
	started := e.started
	e.lifecycleMu.Unlock()

	if started && ch != nil {
		select {
		case ch <- job:
			return
		default:
			return
		}
	}
	e.deliverJob(ctx, job)
}

func (e *Engine) deliverJob(ctx context.Context, job notifyJob) {
	if !job.notifyEmail && !job.notifyWebhook {
		rec := job.history
		rec.Channel = "ui"
		rec.DeliveryStatus = "logged"
		e.insertHistorySafe(ctx, &rec)
		return
	}

	if job.notifyEmail {
		rec := job.history
		rec.Channel = "email"
		subject := fmt.Sprintf("【SyslogGuard %s】%s", rec.RiskLevelZH, rec.TitleZH)
		err := sendSMTP(ctx, e.cfg, e.secrets, subject, rec.MessageZH)
		if err != nil {
			rec.DeliveryStatus = "failed"
			rec.ErrorDetail = err.Error()
		} else {
			rec.DeliveryStatus = "sent"
		}
		e.insertHistorySafe(ctx, &rec)
	}

	if job.notifyWebhook {
		rec := job.history
		rec.Channel = "webhook"
		p := WebhookPayload{
			Title:           rec.TitleZH,
			Message:         rec.MessageZH,
			RiskLevel:       rec.RiskLevelZH,
			RuleName:        rec.RuleName,
			SuppressedCount: rec.SuppressedCount,
			TriggeredAt:     rec.TriggeredAt,
		}
		err := sendWebhook(ctx, e.cfg, e.secrets, job.webhookTemplate, p)
		if err != nil {
			rec.DeliveryStatus = "failed"
			rec.ErrorDetail = err.Error()
		} else {
			rec.DeliveryStatus = "sent"
		}
		e.insertHistorySafe(ctx, &rec)
	}
}

func (e *Engine) insertHistorySafe(ctx context.Context, h *model.AlertHistory) {
	if e.store == nil || e.store.Alerts == nil {
		return
	}
	_ = e.store.Alerts.InsertHistory(ctx, h)
}

func (e *Engine) shouldTrigger(rule model.AlertRule, groupKey string, now time.Time) bool {
	threshold := rule.ThresholdCount
	if threshold <= 0 {
		threshold = 1
	}
	if (rule.RuleType == "risk_level" || rule.RuleType == "event_id") && threshold <= 1 {
		return true
	}

	windowSec := rule.WindowSec
	if windowSec <= 0 {
		windowSec = 60
	}
	window := time.Duration(windowSec) * time.Second
	cutoff := now.Add(-window)

	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	groupMap, ok := e.freqWindows[rule.ID]
	if !ok {
		groupMap = make(map[string][]time.Time)
		e.freqWindows[rule.ID] = groupMap
	}

	maxKeys := e.maxGroupKeys
	if maxKeys <= 0 {
		maxKeys = defaultMaxGroupKeys
	}

	ts, exists := groupMap[groupKey]
	if !exists && len(groupMap) >= maxKeys {
		evictGroupKeys(groupMap, cutoff)
	}

	// Prune expired timestamps for this groupKey.
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx > 0 {
		ts = append([]time.Time(nil), ts[idx:]...)
	}

	ts = append(ts, now)
	// Bound per-key slice size to threshold + 1 so memory stays bounded under floods.
	if len(ts) > threshold {
		ts = ts[len(ts)-threshold:]
	}
	groupMap[groupKey] = ts

	return len(ts) >= threshold
}

// evictGroupKeys removes expired keys first; if none are expired, removes the key
// with the oldest most-recent timestamp so map size stays strictly bounded.
func evictGroupKeys(groupMap map[string][]time.Time, cutoff time.Time) {
	evicted := 0
	for k, ts := range groupMap {
		if len(ts) == 0 || ts[len(ts)-1].Before(cutoff) {
			delete(groupMap, k)
			evicted++
		}
	}
	if evicted > 0 {
		return
	}

	var (
		oldestKey  string
		oldestTime time.Time
		hasOldest  bool
	)
	for k, ts := range groupMap {
		last := ts[len(ts)-1]
		if !hasOldest || last.Before(oldestTime) {
			oldestKey = k
			oldestTime = last
			hasOldest = true
		}
	}
	if hasOldest {
		delete(groupMap, oldestKey)
	}
}

func (e *Engine) checkCooldown(dedupKey string, cooldownSec int, now time.Time) (fire bool, suppressed int) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if cooldownSec < 0 {
		cooldownSec = 0
	}
	cooldown := time.Duration(cooldownSec) * time.Second

	cs, exists := e.cooldowns[dedupKey]
	if !exists {
		maxKeys := e.maxCooldownKeys
		if maxKeys <= 0 {
			maxKeys = defaultMaxCooldownKeys
		}
		if len(e.cooldowns) >= maxKeys {
			e.evictCooldownLocked(now, cooldown)
		}
		e.cooldowns[dedupKey] = &cooldownState{lastSent: now, suppressed: 0}
		return true, 0
	}

	if cooldown > 0 && now.Sub(cs.lastSent) < cooldown {
		cs.suppressed++
		return false, 0
	}

	suppressed = cs.suppressed
	cs.lastSent = now
	cs.suppressed = 0
	return true, suppressed
}

func (e *Engine) evictCooldownLocked(now time.Time, cooldown time.Duration) {
	evictAfter := cooldown
	if evictAfter < 5*time.Minute {
		evictAfter = 5 * time.Minute
	}
	for k, cs := range e.cooldowns {
		if now.Sub(cs.lastSent) >= evictAfter {
			delete(e.cooldowns, k)
		}
	}
	if len(e.cooldowns) < e.maxCooldownKeys {
		return
	}
	var (
		oldestKey  string
		oldestTime time.Time
		hasOldest  bool
	)
	for k, cs := range e.cooldowns {
		if !hasOldest || cs.lastSent.Before(oldestTime) {
			oldestKey = k
			oldestTime = cs.lastSent
			hasOldest = true
		}
	}
	if hasOldest {
		delete(e.cooldowns, oldestKey)
	}
}

func matchRuleCriteria(rule model.AlertRule, ev *model.SyslogEvent) bool {
	if rule.MatchVendor != "" && !strings.EqualFold(rule.MatchVendor, ev.Vendor) {
		return false
	}
	if rule.MatchCategoryZH != "" && rule.MatchCategoryZH != ev.CategoryZH {
		return false
	}
	if rule.MatchRiskLevelZH != "" && rule.MatchRiskLevelZH != ev.RiskLevelZH {
		return false
	}
	if rule.MatchEventID != "" && !strings.EqualFold(rule.MatchEventID, ev.EventID) {
		return false
	}
	if rule.MatchAction != "" && !strings.EqualFold(rule.MatchAction, ev.Action) {
		return false
	}
	return true
}

func eventGroupKey(groupBy string, ev *model.SyslogEvent) string {
	switch strings.ToLower(strings.TrimSpace(groupBy)) {
	case "source_ip":
		if ev.SourceIP != "" {
			return ev.SourceIP
		}
		return "unknown"
	case "src_ip":
		if ev.SrcIP != "" {
			return ev.SrcIP
		}
		if ev.SourceIP != "" {
			return ev.SourceIP
		}
		return "unknown"
	case "user_name":
		if ev.UserName != "" {
			return ev.UserName
		}
		return "unknown"
	case "global", "":
		return "global"
	default:
		if ev.SourceIP != "" {
			return ev.SourceIP
		}
		return "global"
	}
}

func buildEventAlertMessage(rule model.AlertRule, ev *model.SyslogEvent, groupKey string, suppressed int) string {
	var b strings.Builder
	if ev.SummaryZH != "" {
		b.WriteString(ev.SummaryZH)
	} else {
		fmt.Fprintf(&b, "觸發規則「%s」", rule.Name)
	}

	var meta []string
	if ev.SourceIP != "" {
		meta = append(meta, "設備 "+ev.SourceIP)
	}
	if ev.SrcIP != "" && ev.SrcIP != ev.SourceIP {
		meta = append(meta, "來源 "+ev.SrcIP)
	}
	if ev.UserName != "" {
		meta = append(meta, "帳號 "+ev.UserName)
	}
	if rule.RuleType == "frequency" && rule.ThresholdCount > 0 {
		meta = append(meta, fmt.Sprintf("%d 秒內達 %d 次（分組：%s）", rule.WindowSec, rule.ThresholdCount, groupKey))
	}
	if len(meta) > 0 {
		b.WriteString("｜")
		b.WriteString(strings.Join(meta, "，"))
	}

	if suppressed > 0 {
		fmt.Fprintf(&b, "（冷卻期間已合併抑制 %d 筆相似事件）", suppressed)
	}
	return b.String()
}
