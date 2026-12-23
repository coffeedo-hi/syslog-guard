package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"syslog-guard/internal/model"
)

const droppedEventsStatKey = "dropped_events_count"

// SettingsRepo handles persistence for system_settings and runtime_stats.
type SettingsRepo struct {
	db *sql.DB
}

// Get retrieves a setting value by key. ok is false if the key does not exist.
func (r *SettingsRepo) Get(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key = ?;", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("storage: get setting %q: %w", key, err)
	}
	return value, true, nil
}

// Set inserts or updates a setting key/value pair.
func (r *SettingsRepo) Set(ctx context.Context, key, value string) error {
	now := model.FormatUTC(time.Now().UTC())
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value      = excluded.value,
			updated_at = excluded.updated_at;
	`, key, value, now)
	if err != nil {
		return fmt.Errorf("storage: set setting %q: %w", key, err)
	}
	return nil
}

// GetAll returns all stored system settings as a key/value map.
func (r *SettingsRepo) GetAll(ctx context.Context) (map[string]string, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT key, value FROM system_settings;")
	if err != nil {
		return nil, fmt.Errorf("storage: list settings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("storage: scan setting: %w", err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate settings: %w", err)
	}
	return out, nil
}

// AddStat atomically increments a runtime_stats counter by delta.
func (r *SettingsRepo) AddStat(ctx context.Context, key string, delta int64) error {
	now := model.FormatUTC(time.Now().UTC())
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO runtime_stats (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value      = runtime_stats.value + excluded.value,
			updated_at = excluded.updated_at;
	`, key, delta, now)
	if err != nil {
		return fmt.Errorf("storage: add stat %q: %w", key, err)
	}
	return nil
}

// GetStat retrieves a runtime_stats counter value, returning 0 if the key has not been set.
func (r *SettingsRepo) GetStat(ctx context.Context, key string) (int64, error) {
	var val int64
	err := r.db.QueryRowContext(ctx, "SELECT value FROM runtime_stats WHERE key = ?;", key).Scan(&val)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("storage: get stat %q: %w", key, err)
	}
	return val, nil
}

// AddDropped increments the dropped_events_count runtime stat by delta.
func (r *SettingsRepo) AddDropped(ctx context.Context, delta int64) error {
	return r.AddStat(ctx, droppedEventsStatKey, delta)
}

// GetDropped returns the cumulative dropped_events_count runtime stat.
func (r *SettingsRepo) GetDropped(ctx context.Context) (int64, error) {
	return r.GetStat(ctx, droppedEventsStatKey)
}
