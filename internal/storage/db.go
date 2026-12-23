package storage

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"syslog-guard/internal/model"
)

// Store wraps the SQLite database connection and exposes typed repositories.
type Store struct {
	db       *sql.DB
	Events   *EventsRepo
	Devices  *DevicesRepo
	Alerts   *AlertsRepo
	Archives *ArchivesRepo
	Settings *SettingsRepo
}

// DB returns the underlying *sql.DB handle.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Close closes the underlying SQLite database connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// IncrementalVacuum reclaims freed database pages when auto_vacuum=INCREMENTAL is active.
func (s *Store) IncrementalVacuum(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "PRAGMA incremental_vacuum;")
	if err != nil {
		return fmt.Errorf("storage: incremental vacuum: %w", err)
	}
	return nil
}

// Open opens (or creates) the SQLite database at dbPath, configures PRAGMAs,
// runs schema migrations, and seeds default alert rules when empty.
func Open(dbPath string) (*Store, error) {
	if !isMemoryDB(dbPath) {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("storage: create db directory %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("storage: open sqlite %q: %w", dbPath, err)
	}

	// Single connection eliminates SQLITE_BUSY under WAL + batched writes.
	db.SetMaxOpenConns(1)

	if err := applyPragmas(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := seedDefaultAlertRules(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db:       db,
		Events:   &EventsRepo{db: db},
		Devices:  &DevicesRepo{db: db},
		Alerts:   &AlertsRepo{db: db},
		Archives: &ArchivesRepo{db: db},
		Settings: &SettingsRepo{db: db},
	}, nil
}

func isMemoryDB(dbPath string) bool {
	return dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
}

func applyPragmas(db *sql.DB) error {
	// auto_vacuum=INCREMENTAL must run before tables are created on a new database.
	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA auto_vacuum = INCREMENTAL;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return fmt.Errorf("storage: apply %q: %w", p, err)
		}
	}
	return nil
}

func migrate(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS syslog_events (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			received_at    TEXT    NOT NULL,
			event_time     TEXT    NOT NULL,
			source_ip      TEXT    NOT NULL DEFAULT '',
			source_host    TEXT    NOT NULL DEFAULT '',
			vendor         TEXT    NOT NULL DEFAULT '',
			product        TEXT    NOT NULL DEFAULT '',
			facility       INTEGER NOT NULL DEFAULT 0,
			severity       INTEGER NOT NULL DEFAULT 0,
			parse_error    INTEGER NOT NULL DEFAULT 0,
			raw_message    TEXT    NOT NULL DEFAULT '',
			summary_zh     TEXT    NOT NULL DEFAULT '',
			risk_level_zh  TEXT    NOT NULL DEFAULT '',
			category_zh    TEXT    NOT NULL DEFAULT '',
			log_type       TEXT    NOT NULL DEFAULT '',
			log_subtype    TEXT    NOT NULL DEFAULT '',
			action         TEXT    NOT NULL DEFAULT '',
			policy_id      TEXT    NOT NULL DEFAULT '',
			event_id       TEXT    NOT NULL DEFAULT '',
			src_ip         TEXT    NOT NULL DEFAULT '',
			src_port       INTEGER NOT NULL DEFAULT 0,
			dst_ip         TEXT    NOT NULL DEFAULT '',
			dst_port       INTEGER NOT NULL DEFAULT 0,
			user_name      TEXT    NOT NULL DEFAULT '',
			interface_name TEXT    NOT NULL DEFAULT '',
			extra_fields   TEXT    NOT NULL DEFAULT '{}'
		);`,
		`CREATE INDEX IF NOT EXISTS idx_events_event_time ON syslog_events(event_time DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_received_at ON syslog_events(received_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_source_time ON syslog_events(source_ip, event_time DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_category_time ON syslog_events(category_zh, event_time DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_risk_time ON syslog_events(risk_level_zh, event_time DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_vendor_time ON syslog_events(vendor, event_time DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_events_action ON syslog_events(action) WHERE action != '';`,
		`CREATE INDEX IF NOT EXISTS idx_events_policy_id ON syslog_events(policy_id) WHERE policy_id != '';`,
		`CREATE INDEX IF NOT EXISTS idx_events_event_id ON syslog_events(event_id) WHERE event_id != '';`,
		`CREATE INDEX IF NOT EXISTS idx_events_src_ip_time ON syslog_events(src_ip, event_time DESC) WHERE src_ip != '';`,
		`CREATE INDEX IF NOT EXISTS idx_events_parse_error ON syslog_events(parse_error, event_time DESC) WHERE parse_error = 1;`,

		`CREATE TABLE IF NOT EXISTS devices (
			source_ip             TEXT    PRIMARY KEY,
			display_name          TEXT    NOT NULL DEFAULT '',
			hostname              TEXT    NOT NULL DEFAULT '',
			vendor                TEXT    NOT NULL DEFAULT '',
			product               TEXT    NOT NULL DEFAULT '',
			first_seen            TEXT    NOT NULL,
			last_seen             TEXT    NOT NULL,
			total_events          INTEGER NOT NULL DEFAULT 0,
			current_eps           REAL    NOT NULL DEFAULT 0,
			heartbeat_timeout_sec INTEGER NOT NULL DEFAULT 300,
			status                TEXT    NOT NULL DEFAULT 'online',
			muted                 INTEGER NOT NULL DEFAULT 0,
			updated_at            TEXT    NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_devices_status_lastseen ON devices(status, last_seen);`,

		`CREATE TABLE IF NOT EXISTS alert_rules (
			id                  INTEGER PRIMARY KEY AUTOINCREMENT,
			name                TEXT    NOT NULL,
			enabled             INTEGER NOT NULL DEFAULT 1,
			rule_type           TEXT    NOT NULL,
			match_vendor        TEXT    NOT NULL DEFAULT '',
			match_category_zh   TEXT    NOT NULL DEFAULT '',
			match_risk_level_zh TEXT    NOT NULL DEFAULT '',
			match_event_id      TEXT    NOT NULL DEFAULT '',
			match_action        TEXT    NOT NULL DEFAULT '',
			group_by            TEXT    NOT NULL DEFAULT '',
			threshold_count     INTEGER NOT NULL DEFAULT 1,
			window_sec          INTEGER NOT NULL DEFAULT 60,
			cooldown_sec        INTEGER NOT NULL DEFAULT 300,
			notify_email        INTEGER NOT NULL DEFAULT 0,
			notify_webhook      INTEGER NOT NULL DEFAULT 0,
			webhook_template    TEXT    NOT NULL DEFAULT '',
			created_at          TEXT    NOT NULL,
			updated_at          TEXT    NOT NULL
		);`,

		`CREATE TABLE IF NOT EXISTS alert_history (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			rule_id          INTEGER REFERENCES alert_rules(id) ON DELETE SET NULL,
			rule_name        TEXT    NOT NULL,
			dedup_key        TEXT    NOT NULL DEFAULT '',
			risk_level_zh    TEXT    NOT NULL DEFAULT '',
			title_zh         TEXT    NOT NULL,
			message_zh       TEXT    NOT NULL,
			suppressed_count INTEGER NOT NULL DEFAULT 0,
			channel          TEXT    NOT NULL DEFAULT '',
			delivery_status  TEXT    NOT NULL DEFAULT '',
			error_detail     TEXT    NOT NULL DEFAULT '',
			triggered_at     TEXT    NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_alert_history_time ON alert_history(triggered_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_alert_history_dedup ON alert_history(dedup_key, triggered_at DESC);`,

		`CREATE TABLE IF NOT EXISTS archive_records (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			archive_date     TEXT    NOT NULL,
			source_ip        TEXT    NOT NULL,
			rel_path         TEXT    NOT NULL UNIQUE,
			event_count      INTEGER NOT NULL DEFAULT 0,
			size_bytes       INTEGER NOT NULL DEFAULT 0,
			sha256_hash      TEXT    NOT NULL DEFAULT '',
			created_at       TEXT    NOT NULL,
			last_verified_at TEXT    NOT NULL DEFAULT '',
			verify_status    TEXT    NOT NULL DEFAULT 'pending'
		);`,
		`CREATE INDEX IF NOT EXISTS idx_archives_date_ip ON archive_records(archive_date, source_ip);`,

		`CREATE TABLE IF NOT EXISTS system_settings (
			key        TEXT PRIMARY KEY,
			value      TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,

		`CREATE TABLE IF NOT EXISTS runtime_stats (
			key        TEXT    PRIMARY KEY,
			value      INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT    NOT NULL
		);`,
	}

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("storage: begin migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("storage: migration statement failed: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit migration: %w", err)
	}
	return nil
}

func seedDefaultAlertRules(db *sql.DB) error {
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM alert_rules;").Scan(&count); err != nil {
		return fmt.Errorf("storage: count alert_rules: %w", err)
	}
	if count > 0 {
		return nil
	}

	now := model.FormatUTC(time.Now().UTC())
	defaults := []model.AlertRule{
		{
			Name:             "高危險安全事件即時告警",
			Enabled:          true,
			RuleType:         "risk_level",
			MatchRiskLevelZH: model.RiskDanger,
			ThresholdCount:   1,
			WindowSec:        60,
			CooldownSec:      300,
			CreatedAt:        now,
			UpdatedAt:        now,
		},
		{
			Name:             "暴力破解偵測（5分鐘內同來源登入失敗超過10次）",
			Enabled:          true,
			RuleType:         "frequency",
			MatchCategoryZH:  model.CatLogin,
			MatchRiskLevelZH: model.RiskWarning,
			GroupBy:          "src_ip",
			ThresholdCount:   10,
			WindowSec:        300,
			CooldownSec:      900,
			CreatedAt:        now,
			UpdatedAt:        now,
		},
		{
			Name:           "設備失聯提醒",
			Enabled:        true,
			RuleType:       "heartbeat_offline",
			ThresholdCount: 1,
			WindowSec:      600,
			CooldownSec:    1800,
			CreatedAt:      now,
			UpdatedAt:      now,
		},
	}

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("storage: begin seed alert_rules: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`
		INSERT INTO alert_rules (
			name, enabled, rule_type,
			match_vendor, match_category_zh, match_risk_level_zh, match_event_id, match_action,
			group_by, threshold_count, window_sec, cooldown_sec,
			notify_email, notify_webhook, webhook_template,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`)
	if err != nil {
		return fmt.Errorf("storage: prepare seed alert_rules: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, r := range defaults {
		if _, err := stmt.Exec(
			r.Name, boolToInt(r.Enabled), r.RuleType,
			r.MatchVendor, r.MatchCategoryZH, r.MatchRiskLevelZH, r.MatchEventID, r.MatchAction,
			r.GroupBy, r.ThresholdCount, r.WindowSec, r.CooldownSec,
			boolToInt(r.NotifyEmail), boolToInt(r.NotifyWebhook), r.WebhookTemplate,
			r.CreatedAt, r.UpdatedAt,
		); err != nil {
			return fmt.Errorf("storage: insert default alert rule %q: %w", r.Name, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit seed alert_rules: %w", err)
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
