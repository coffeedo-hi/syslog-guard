package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"syslog-guard/internal/model"
)

const defaultAlertHistoryLimit = 100

const alertRuleSelectColumns = `
	id, name, enabled, rule_type,
	match_vendor, match_category_zh, match_risk_level_zh, match_event_id, match_action,
	group_by, threshold_count, window_sec, cooldown_sec,
	notify_email, notify_webhook, webhook_template,
	created_at, updated_at
`

// AlertsRepo handles persistence for alert_rules and alert_history.
type AlertsRepo struct {
	db *sql.DB
}

// ListRules returns all configured alert rules ordered by ID ascending.
func (r *AlertsRepo) ListRules(ctx context.Context) ([]model.AlertRule, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+alertRuleSelectColumns+" FROM alert_rules ORDER BY id ASC;")
	if err != nil {
		return nil, fmt.Errorf("storage: list alert rules: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var rules []model.AlertRule
	for rows.Next() {
		rule, err := scanAlertRule(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan alert rule: %w", err)
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate alert rules: %w", err)
	}
	if rules == nil {
		rules = []model.AlertRule{}
	}
	return rules, nil
}

// GetRule fetches a single alert rule by ID. Returns sql.ErrNoRows if not found.
func (r *AlertsRepo) GetRule(ctx context.Context, id int64) (*model.AlertRule, error) {
	rule, err := scanAlertRule(r.db.QueryRowContext(ctx, "SELECT "+alertRuleSelectColumns+" FROM alert_rules WHERE id = ?;", id))
	if err != nil {
		return nil, err
	}
	return &rule, nil
}

// CreateRule inserts a new alert rule and returns its generated ID.
func (r *AlertsRepo) CreateRule(ctx context.Context, rule *model.AlertRule) (int64, error) {
	now := model.FormatUTC(time.Now().UTC())
	if rule.CreatedAt == "" {
		rule.CreatedAt = now
	}
	if rule.UpdatedAt == "" {
		rule.UpdatedAt = now
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO alert_rules (
			name, enabled, rule_type,
			match_vendor, match_category_zh, match_risk_level_zh, match_event_id, match_action,
			group_by, threshold_count, window_sec, cooldown_sec,
			notify_email, notify_webhook, webhook_template,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`,
		rule.Name, boolToInt(rule.Enabled), rule.RuleType,
		rule.MatchVendor, rule.MatchCategoryZH, rule.MatchRiskLevelZH, rule.MatchEventID, rule.MatchAction,
		rule.GroupBy, rule.ThresholdCount, rule.WindowSec, rule.CooldownSec,
		boolToInt(rule.NotifyEmail), boolToInt(rule.NotifyWebhook), rule.WebhookTemplate,
		rule.CreatedAt, rule.UpdatedAt,
	)
	if err != nil {
		return 0, fmt.Errorf("storage: create alert rule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("storage: alert rule last insert id: %w", err)
	}
	rule.ID = id
	return id, nil
}

// UpdateRule updates an existing alert rule. Returns sql.ErrNoRows if not found.
func (r *AlertsRepo) UpdateRule(ctx context.Context, rule *model.AlertRule) error {
	now := model.FormatUTC(time.Now().UTC())
	rule.UpdatedAt = now

	res, err := r.db.ExecContext(ctx, `
		UPDATE alert_rules SET
			name = ?, enabled = ?, rule_type = ?,
			match_vendor = ?, match_category_zh = ?, match_risk_level_zh = ?, match_event_id = ?, match_action = ?,
			group_by = ?, threshold_count = ?, window_sec = ?, cooldown_sec = ?,
			notify_email = ?, notify_webhook = ?, webhook_template = ?,
			updated_at = ?
		WHERE id = ?;
	`,
		rule.Name, boolToInt(rule.Enabled), rule.RuleType,
		rule.MatchVendor, rule.MatchCategoryZH, rule.MatchRiskLevelZH, rule.MatchEventID, rule.MatchAction,
		rule.GroupBy, rule.ThresholdCount, rule.WindowSec, rule.CooldownSec,
		boolToInt(rule.NotifyEmail), boolToInt(rule.NotifyWebhook), rule.WebhookTemplate,
		rule.UpdatedAt, rule.ID,
	)
	if err != nil {
		return fmt.Errorf("storage: update alert rule %d: %w", rule.ID, err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteRule removes an alert rule by ID. Returns sql.ErrNoRows if not found.
func (r *AlertsRepo) DeleteRule(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, "DELETE FROM alert_rules WHERE id = ?;", id)
	if err != nil {
		return fmt.Errorf("storage: delete alert rule %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// InsertHistory inserts a triggered alert history record.
func (r *AlertsRepo) InsertHistory(ctx context.Context, h *model.AlertHistory) error {
	if h.TriggeredAt == "" {
		h.TriggeredAt = model.FormatUTC(time.Now().UTC())
	}

	var ruleID sql.NullInt64
	if h.RuleID != nil {
		ruleID = sql.NullInt64{Int64: *h.RuleID, Valid: true}
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO alert_history (
			rule_id, rule_name, dedup_key, risk_level_zh,
			title_zh, message_zh, suppressed_count,
			channel, delivery_status, error_detail, triggered_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`,
		ruleID, h.RuleName, h.DedupKey, h.RiskLevelZH,
		h.TitleZH, h.MessageZH, h.SuppressedCount,
		h.Channel, h.DeliveryStatus, h.ErrorDetail, h.TriggeredAt,
	)
	if err != nil {
		return fmt.Errorf("storage: insert alert history: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		h.ID = id
	}
	return nil
}

// ListHistory returns recent alert history records ordered newest first.
func (r *AlertsRepo) ListHistory(ctx context.Context, limit int) ([]model.AlertHistory, error) {
	if limit <= 0 {
		limit = defaultAlertHistoryLimit
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT
			id, rule_id, rule_name, dedup_key, risk_level_zh,
			title_zh, message_zh, suppressed_count,
			channel, delivery_status, error_detail, triggered_at
		FROM alert_history
		ORDER BY triggered_at DESC, id DESC
		LIMIT ?;
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list alert history: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var history []model.AlertHistory
	for rows.Next() {
		var h model.AlertHistory
		var ruleID sql.NullInt64
		if err := rows.Scan(
			&h.ID, &ruleID, &h.RuleName, &h.DedupKey, &h.RiskLevelZH,
			&h.TitleZH, &h.MessageZH, &h.SuppressedCount,
			&h.Channel, &h.DeliveryStatus, &h.ErrorDetail, &h.TriggeredAt,
		); err != nil {
			return nil, fmt.Errorf("storage: scan alert history: %w", err)
		}
		if ruleID.Valid {
			v := ruleID.Int64
			h.RuleID = &v
		}
		history = append(history, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate alert history: %w", err)
	}
	if history == nil {
		history = []model.AlertHistory{}
	}
	return history, nil
}

func scanAlertRule(sc rowScanner) (model.AlertRule, error) {
	var r model.AlertRule
	var enabledInt, emailInt, webhookInt int
	err := sc.Scan(
		&r.ID, &r.Name, &enabledInt, &r.RuleType,
		&r.MatchVendor, &r.MatchCategoryZH, &r.MatchRiskLevelZH, &r.MatchEventID, &r.MatchAction,
		&r.GroupBy, &r.ThresholdCount, &r.WindowSec, &r.CooldownSec,
		&emailInt, &webhookInt, &r.WebhookTemplate,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return model.AlertRule{}, err
	}
	r.Enabled = enabledInt != 0
	r.NotifyEmail = emailInt != 0
	r.NotifyWebhook = webhookInt != 0
	return r, nil
}
