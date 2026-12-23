package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"syslog-guard/internal/model"
)

const deviceSelectColumns = `
	source_ip, display_name, hostname, vendor, product,
	first_seen, last_seen, total_events, current_eps,
	heartbeat_timeout_sec, status, muted, updated_at
`

// DevicesRepo handles persistence for monitored devices.
type DevicesRepo struct {
	db *sql.DB
}

// List returns all devices ordered by most recently seen first.
func (r *DevicesRepo) List(ctx context.Context) ([]model.Device, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+deviceSelectColumns+" FROM devices ORDER BY last_seen DESC, source_ip ASC;")
	if err != nil {
		return nil, fmt.Errorf("storage: list devices: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var devices []model.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan device row: %w", err)
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate device rows: %w", err)
	}
	if devices == nil {
		devices = []model.Device{}
	}
	return devices, nil
}

// Get fetches a single device by source IP. Returns sql.ErrNoRows if not found.
func (r *DevicesRepo) Get(ctx context.Context, sourceIP string) (*model.Device, error) {
	d, err := scanDevice(r.db.QueryRowContext(ctx, "SELECT "+deviceSelectColumns+" FROM devices WHERE source_ip = ?;", sourceIP))
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// UpsertHeartbeat inserts or updates runtime device heartbeat metrics.
// It never overwrites user-configured display_name, heartbeat_timeout_sec, or muted fields.
func (r *DevicesRepo) UpsertHeartbeat(ctx context.Context, sourceIP, hostname, vendor, product, lastSeenUTC string, addedEvents int64, eps float64, status string) error {
	now := model.FormatUTC(time.Now().UTC())
	if lastSeenUTC == "" {
		lastSeenUTC = now
	}
	if status == "" {
		status = "online"
	}

	_, err := r.db.ExecContext(ctx, `
		INSERT INTO devices (
			source_ip, display_name, hostname, vendor, product,
			first_seen, last_seen, total_events, current_eps,
			heartbeat_timeout_sec, status, muted, updated_at
		) VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, 300, ?, 0, ?)
		ON CONFLICT(source_ip) DO UPDATE SET
			hostname     = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
			vendor       = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			product      = CASE WHEN excluded.product != '' THEN excluded.product ELSE devices.product END,
			last_seen    = CASE WHEN excluded.last_seen > devices.last_seen THEN excluded.last_seen ELSE devices.last_seen END,
			total_events = devices.total_events + excluded.total_events,
			current_eps  = excluded.current_eps,
			status       = excluded.status,
			updated_at   = excluded.updated_at;
	`, sourceIP, hostname, vendor, product, lastSeenUTC, lastSeenUTC, addedEvents, eps, status, now)
	if err != nil {
		return fmt.Errorf("storage: upsert device heartbeat %q: %w", sourceIP, err)
	}
	return nil
}

// SetStatus updates a device's online/offline status. Returns sql.ErrNoRows if the device does not exist.
func (r *DevicesRepo) SetStatus(ctx context.Context, sourceIP, status, updatedAtUTC string) error {
	if updatedAtUTC == "" {
		updatedAtUTC = model.FormatUTC(time.Now().UTC())
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE devices SET status = ?, updated_at = ? WHERE source_ip = ?;
	`, status, updatedAtUTC, sourceIP)
	if err != nil {
		return fmt.Errorf("storage: set device status %q: %w", sourceIP, err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateMeta updates user-managed metadata for a device. Returns sql.ErrNoRows if the device does not exist.
func (r *DevicesRepo) UpdateMeta(ctx context.Context, sourceIP, displayName string, heartbeatTimeoutSec int, muted bool) error {
	now := model.FormatUTC(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE devices
		SET display_name = ?, heartbeat_timeout_sec = ?, muted = ?, updated_at = ?
		WHERE source_ip = ?;
	`, displayName, heartbeatTimeoutSec, boolToInt(muted), now, sourceIP)
	if err != nil {
		return fmt.Errorf("storage: update device meta %q: %w", sourceIP, err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func scanDevice(sc rowScanner) (model.Device, error) {
	var d model.Device
	var mutedInt int
	err := sc.Scan(
		&d.SourceIP, &d.DisplayName, &d.Hostname, &d.Vendor, &d.Product,
		&d.FirstSeen, &d.LastSeen, &d.TotalEvents, &d.CurrentEPS,
		&d.HeartbeatTimeoutSec, &d.Status, &mutedInt, &d.UpdatedAt,
	)
	if err != nil {
		return model.Device{}, err
	}
	d.Muted = mutedInt != 0
	return d, nil
}
