package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"syslog-guard/internal/model"
)

const defaultArchiveListLimit = 100

const archiveSelectColumns = `
	id, archive_date, source_ip, rel_path, event_count,
	size_bytes, sha256_hash, created_at, last_verified_at, verify_status
`

// ArchivesRepo handles persistence for cold-storage archive_records.
type ArchivesRepo struct {
	db *sql.DB
}

// Insert inserts a new archive record and returns its generated ID.
func (r *ArchivesRepo) Insert(ctx context.Context, rec *model.ArchiveRecord) (int64, error) {
	if rec.CreatedAt == "" {
		rec.CreatedAt = model.FormatUTC(time.Now().UTC())
	}
	if rec.VerifyStatus == "" {
		rec.VerifyStatus = "pending"
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO archive_records (
			archive_date, source_ip, rel_path, event_count,
			size_bytes, sha256_hash, created_at, last_verified_at, verify_status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
	`,
		rec.ArchiveDate, rec.SourceIP, rec.RelPath, rec.EventCount,
		rec.SizeBytes, rec.SHA256Hash, rec.CreatedAt, rec.LastVerifiedAt, rec.VerifyStatus,
	)
	if err != nil {
		return 0, fmt.Errorf("storage: insert archive record %q: %w", rec.RelPath, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("storage: archive record last insert id: %w", err)
	}
	rec.ID = id
	return id, nil
}

// Upsert inserts a new archive record or updates event_count, size_bytes, sha256_hash,
// last_verified_at, and verify_status when rel_path already exists.
func (r *ArchivesRepo) Upsert(ctx context.Context, rec *model.ArchiveRecord) (int64, error) {
	if rec.CreatedAt == "" {
		rec.CreatedAt = model.FormatUTC(time.Now().UTC())
	}
	if rec.VerifyStatus == "" {
		rec.VerifyStatus = "pending"
	}

	var id int64
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO archive_records (
			archive_date, source_ip, rel_path, event_count,
			size_bytes, sha256_hash, created_at, last_verified_at, verify_status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(rel_path) DO UPDATE SET
			archive_date     = excluded.archive_date,
			source_ip        = excluded.source_ip,
			event_count      = excluded.event_count,
			size_bytes       = excluded.size_bytes,
			sha256_hash      = excluded.sha256_hash,
			last_verified_at = excluded.last_verified_at,
			verify_status    = excluded.verify_status
		RETURNING id;
	`,
		rec.ArchiveDate, rec.SourceIP, rec.RelPath, rec.EventCount,
		rec.SizeBytes, rec.SHA256Hash, rec.CreatedAt, rec.LastVerifiedAt, rec.VerifyStatus,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("storage: upsert archive record %q: %w", rec.RelPath, err)
	}
	rec.ID = id
	return id, nil
}

// List returns recent archive records ordered by archive_date DESC, id DESC.
func (r *ArchivesRepo) List(ctx context.Context, limit int) ([]model.ArchiveRecord, error) {
	if limit <= 0 {
		limit = defaultArchiveListLimit
	}
	rows, err := r.db.QueryContext(ctx,
		"SELECT "+archiveSelectColumns+" FROM archive_records ORDER BY archive_date DESC, id DESC LIMIT ?;",
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: list archive records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanArchives(rows)
}

// Get fetches a single archive record by ID. Returns sql.ErrNoRows if not found.
func (r *ArchivesRepo) Get(ctx context.Context, id int64) (*model.ArchiveRecord, error) {
	rec, err := scanArchive(r.db.QueryRowContext(ctx,
		"SELECT "+archiveSelectColumns+" FROM archive_records WHERE id = ?;",
		id,
	))
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// UpdateVerifyStatus updates verify_status and last_verified_at for an archive record.
// Returns sql.ErrNoRows if not found.
func (r *ArchivesRepo) UpdateVerifyStatus(ctx context.Context, id int64, status, verifiedAtUTC string) error {
	if verifiedAtUTC == "" {
		verifiedAtUTC = model.FormatUTC(time.Now().UTC())
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE archive_records SET verify_status = ?, last_verified_at = ? WHERE id = ?;
	`, status, verifiedAtUTC, id)
	if err != nil {
		return fmt.Errorf("storage: update archive verify status %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListActiveOldestFirst returns all non-pruned archive records ordered oldest first for quota pruning.
func (r *ArchivesRepo) ListActiveOldestFirst(ctx context.Context) ([]model.ArchiveRecord, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT "+archiveSelectColumns+" FROM archive_records WHERE verify_status != 'pruned' ORDER BY archive_date ASC, created_at ASC, id ASC;",
	)
	if err != nil {
		return nil, fmt.Errorf("storage: list active archive records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanArchives(rows)
}

// TotalActiveBytes returns the total byte size of all non-pruned archives.
func (r *ArchivesRepo) TotalActiveBytes(ctx context.Context) (int64, error) {
	var total int64
	if err := r.db.QueryRowContext(ctx,
		"SELECT COALESCE(SUM(size_bytes), 0) FROM archive_records WHERE verify_status != 'pruned';",
	).Scan(&total); err != nil {
		return 0, fmt.Errorf("storage: sum active archive bytes: %w", err)
	}
	return total, nil
}

func scanArchive(sc rowScanner) (model.ArchiveRecord, error) {
	var rec model.ArchiveRecord
	err := sc.Scan(
		&rec.ID, &rec.ArchiveDate, &rec.SourceIP, &rec.RelPath, &rec.EventCount,
		&rec.SizeBytes, &rec.SHA256Hash, &rec.CreatedAt, &rec.LastVerifiedAt, &rec.VerifyStatus,
	)
	if err != nil {
		return model.ArchiveRecord{}, err
	}
	return rec, nil
}

func scanArchives(rows *sql.Rows) ([]model.ArchiveRecord, error) {
	var records []model.ArchiveRecord
	for rows.Next() {
		rec, err := scanArchive(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: scan archive record: %w", err)
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate archive records: %w", err)
	}
	if records == nil {
		records = []model.ArchiveRecord{}
	}
	return records, nil
}
