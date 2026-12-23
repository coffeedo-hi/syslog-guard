package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"syslog-guard/internal/model"
)

const (
	defaultEventQueryLimit = 100
	maxEventQueryLimit     = 1000
	defaultExportMaxRows   = 100000
	deleteChunkSize        = 500
)

const eventSelectColumns = `
	e.id, e.received_at, e.event_time, e.source_ip, e.source_host,
	COALESCE(d.display_name, ''),
	e.vendor, e.product, e.facility, e.severity, e.parse_error,
	e.raw_message, e.summary_zh, e.risk_level_zh, e.category_zh,
	e.log_type, e.log_subtype, e.action, e.policy_id, e.event_id,
	e.src_ip, e.src_port, e.dst_ip, e.dst_port,
	e.user_name, e.interface_name, e.extra_fields
`

// EventsRepo handles persistence and querying for syslog_events.
type EventsRepo struct {
	db *sql.DB
}

// InsertBatch inserts a batch of syslog events inside a single transaction using a prepared statement.
// Nil entries are skipped and empty batches are a no-op.
func (r *EventsRepo) InsertBatch(ctx context.Context, events []*model.SyslogEvent) error {
	if len(events) == 0 {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: begin event batch tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO syslog_events (
			received_at, event_time, source_ip, source_host,
			vendor, product, facility, severity, parse_error,
			raw_message, summary_zh, risk_level_zh, category_zh,
			log_type, log_subtype, action, policy_id, event_id,
			src_ip, src_port, dst_ip, dst_port,
			user_name, interface_name, extra_fields
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`)
	if err != nil {
		return fmt.Errorf("storage: prepare event insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, ev := range events {
		if ev == nil {
			continue
		}
		res, err := stmt.ExecContext(ctx,
			ev.ReceivedAt, ev.EventTime, ev.SourceIP, ev.SourceHost,
			ev.Vendor, ev.Product, ev.Facility, ev.Severity, boolToInt(ev.ParseError),
			ev.RawMessage, ev.SummaryZH, ev.RiskLevelZH, ev.CategoryZH,
			ev.LogType, ev.LogSubtype, ev.Action, ev.PolicyID, ev.EventID,
			ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort,
			ev.UserName, ev.InterfaceName, ev.ExtraFieldsJSON(),
		)
		if err != nil {
			return fmt.Errorf("storage: insert event: %w", err)
		}
		if id, err := res.LastInsertId(); err == nil {
			ev.ID = id
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit event batch tx: %w", err)
	}
	return nil
}

// QueryEvents returns filtered events (joined with devices.display_name) and the total matching count.
func (r *EventsRepo) QueryEvents(ctx context.Context, f model.EventFilter) ([]model.SyslogEvent, int64, error) {
	whereClause, args := buildEventWhere(f)

	var total int64
	countSQL := "SELECT COUNT(*) FROM syslog_events e" + whereClause + ";"
	if err := r.db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("storage: count events: %w", err)
	}

	limit := f.Limit
	if limit <= 0 {
		limit = defaultEventQueryLimit
	} else if limit > maxEventQueryLimit {
		limit = maxEventQueryLimit
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	querySQL := "SELECT " + eventSelectColumns +
		" FROM syslog_events e LEFT JOIN devices d ON d.source_ip = e.source_ip" +
		whereClause +
		" ORDER BY e.event_time DESC, e.id DESC LIMIT ? OFFSET ?;"
	queryArgs := append(append([]any{}, args...), limit, offset)

	rows, err := r.db.QueryContext(ctx, querySQL, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("storage: query events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	events, err := scanEvents(rows)
	if err != nil {
		return nil, 0, err
	}
	return events, total, nil
}

// GetEventByID fetches a single event by primary key, joined with devices.display_name.
// Returns sql.ErrNoRows if no matching event exists.
func (r *EventsRepo) GetEventByID(ctx context.Context, id int64) (*model.SyslogEvent, error) {
	querySQL := "SELECT " + eventSelectColumns +
		" FROM syslog_events e LEFT JOIN devices d ON d.source_ip = e.source_ip WHERE e.id = ?;"
	ev, err := scanEventRow(r.db.QueryRowContext(ctx, querySQL, id))
	if err != nil {
		return nil, err
	}
	return ev, nil
}

// GetDashboardKPI computes daily UTC event counters, device online/offline counts, and dropped events.
func (r *EventsRepo) GetDashboardKPI(ctx context.Context, nowUTC time.Time) (*model.DashboardKPI, error) {
	dayStart := model.FormatUTC(nowUTC.UTC().Truncate(24 * time.Hour))
	kpi := &model.DashboardKPI{}

	err := r.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN category_zh = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category_zh = ? AND risk_level_zh IN (?, ?) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level_zh = ? THEN 1 ELSE 0 END), 0)
		FROM syslog_events
		WHERE event_time >= ?;
	`,
		model.CatSecurityBlock,
		model.CatLogin, model.RiskWarning, model.RiskDanger,
		model.RiskDanger,
		dayStart,
	).Scan(&kpi.TodayBlockedCount, &kpi.TodayLoginFailCount, &kpi.TodayDangerCount)
	if err != nil {
		return nil, fmt.Errorf("storage: query event KPIs: %w", err)
	}

	err = r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'online' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'offline' THEN 1 ELSE 0 END), 0)
		FROM devices;
	`).Scan(&kpi.TotalDevices, &kpi.OnlineDevices, &kpi.OfflineDevices)
	if err != nil {
		return nil, fmt.Errorf("storage: query device KPIs: %w", err)
	}

	var dropped int64
	err = r.db.QueryRowContext(ctx, `SELECT value FROM runtime_stats WHERE key = ?;`, droppedEventsStatKey).Scan(&dropped)
	if err != nil && err != sql.ErrNoRows {
		return nil, fmt.Errorf("storage: query dropped events stat: %w", err)
	}
	kpi.DroppedEventsCount = dropped

	return kpi, nil
}

// FetchExpiredEvents retrieves events older than cutoffUTC ordered by event_time ASC, source_ip ASC.
func (r *EventsRepo) FetchExpiredEvents(ctx context.Context, cutoffUTC string, limit int) ([]model.SyslogEvent, error) {
	if limit <= 0 {
		limit = deleteChunkSize
	}

	querySQL := "SELECT " + eventSelectColumns +
		" FROM syslog_events e LEFT JOIN devices d ON d.source_ip = e.source_ip" +
		" WHERE e.event_time < ? ORDER BY e.event_time ASC, e.source_ip ASC, e.id ASC LIMIT ?;"

	rows, err := r.db.QueryContext(ctx, querySQL, cutoffUTC, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: fetch expired events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanEvents(rows)
}

// DeleteEventsByIDs deletes events matching the given IDs in chunks of at most 500 placeholders.
func (r *EventsRepo) DeleteEventsByIDs(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: begin delete events tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for start := 0; start < len(ids); start += deleteChunkSize {
		end := start + deleteChunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]

		placeholders := strings.Repeat("?,", len(chunk)-1) + "?"
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}

		query := "DELETE FROM syslog_events WHERE id IN (" + placeholders + ");"
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("storage: delete events chunk: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit delete events tx: %w", err)
	}
	return nil
}

// QueryForExport returns filtered events up to maxRows for CSV/JSON export.
func (r *EventsRepo) QueryForExport(ctx context.Context, f model.EventFilter, maxRows int) ([]model.SyslogEvent, error) {
	if maxRows <= 0 {
		maxRows = defaultExportMaxRows
	}
	whereClause, args := buildEventWhere(f)

	querySQL := "SELECT " + eventSelectColumns +
		" FROM syslog_events e LEFT JOIN devices d ON d.source_ip = e.source_ip" +
		whereClause +
		" ORDER BY e.event_time DESC, e.id DESC LIMIT ?;"
	queryArgs := append(append([]any{}, args...), maxRows)

	rows, err := r.db.QueryContext(ctx, querySQL, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("storage: query events for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanEvents(rows)
}

func buildEventWhere(f model.EventFilter) (string, []any) {
	var conds []string
	var args []any

	if f.OnlyImportant {
		conds = append(conds, "e.risk_level_zh IN (?, ?, ?)")
		args = append(args, model.RiskNotice, model.RiskWarning, model.RiskDanger)
	}
	if f.CategoryZH != "" {
		conds = append(conds, "e.category_zh = ?")
		args = append(args, f.CategoryZH)
	}
	if f.RiskLevelZH != "" {
		conds = append(conds, "e.risk_level_zh = ?")
		args = append(args, f.RiskLevelZH)
	}
	if f.Vendor != "" {
		conds = append(conds, "e.vendor = ?")
		args = append(args, f.Vendor)
	}
	if f.SourceIP != "" {
		conds = append(conds, "e.source_ip = ?")
		args = append(args, f.SourceIP)
	}
	if f.ParseErrorOnly {
		conds = append(conds, "e.parse_error = 1")
	}
	if f.FromUTC != "" {
		conds = append(conds, "e.event_time >= ?")
		args = append(args, f.FromUTC)
	}
	if f.ToUTC != "" {
		conds = append(conds, "e.event_time <= ?")
		args = append(args, f.ToUTC)
	}
	if f.Keyword != "" {
		pattern := "%" + escapeLike(f.Keyword) + "%"
		conds = append(conds, `(e.summary_zh LIKE ? ESCAPE '\' OR e.raw_message LIKE ? ESCAPE '\' OR e.src_ip LIKE ? ESCAPE '\' OR e.user_name LIKE ? ESCAPE '\' OR e.source_host LIKE ? ESCAPE '\' OR e.action LIKE ? ESCAPE '\' OR e.policy_id LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern, pattern, pattern, pattern, pattern, pattern)
	}

	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEvent(sc rowScanner) (model.SyslogEvent, error) {
	var ev model.SyslogEvent
	var parseErrInt int
	var extraRaw string

	err := sc.Scan(
		&ev.ID, &ev.ReceivedAt, &ev.EventTime, &ev.SourceIP, &ev.SourceHost,
		&ev.DeviceDisplayName,
		&ev.Vendor, &ev.Product, &ev.Facility, &ev.Severity, &parseErrInt,
		&ev.RawMessage, &ev.SummaryZH, &ev.RiskLevelZH, &ev.CategoryZH,
		&ev.LogType, &ev.LogSubtype, &ev.Action, &ev.PolicyID, &ev.EventID,
		&ev.SrcIP, &ev.SrcPort, &ev.DstIP, &ev.DstPort,
		&ev.UserName, &ev.InterfaceName, &extraRaw,
	)
	if err != nil {
		return model.SyslogEvent{}, err
	}

	ev.ParseError = parseErrInt != 0
	if extraRaw != "" && extraRaw != "{}" {
		var extra map[string]any
		if err := json.Unmarshal([]byte(extraRaw), &extra); err == nil && len(extra) > 0 {
			ev.ExtraFields = extra
		}
	}
	return ev, nil
}

func scanEventRow(row *sql.Row) (*model.SyslogEvent, error) {
	ev, err := scanEvent(row)
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func scanEvents(rows *sql.Rows) ([]model.SyslogEvent, error) {
	var events []model.SyslogEvent
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan event row: %w", err)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate event rows: %w", err)
	}
	if events == nil {
		events = []model.SyslogEvent{}
	}
	return events, nil
}
