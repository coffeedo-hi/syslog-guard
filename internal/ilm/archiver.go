package ilm

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

const (
	defaultArchiveChunkSize = 2000
	defaultMaxArchiveMB     = 2048
	bytesPerMB              = int64(1024 * 1024)
)

type archiveGroupKey struct {
	archiveDate string
	sourceIP    string
}

// Archiver manages Information Lifecycle Management (ILM): exporting expired hot
// SQLite events into gzipped NDJSON cold archives with SHA-256 integrity records,
// reclaiming SQLite pages, and enforcing disk quotas by pruning oldest archives first.
type Archiver struct {
	cfg     config.StorageConfig
	store   *storage.Store
	nowFunc func() time.Time

	runMu sync.Mutex

	lifecycleMu sync.Mutex
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	started     bool
}

// NewArchiver constructs an Archiver configured with StorageConfig and Store.
func NewArchiver(cfg config.StorageConfig, store *storage.Store) *Archiver {
	return &Archiver{
		cfg:     cfg,
		store:   store,
		nowFunc: time.Now,
	}
}

// Start runs ILM archival periodically using cfg.ILMIntervalMinutes.
func (a *Archiver) Start(ctx context.Context) {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.started {
		return
	}

	intervalMin := a.cfg.ILMIntervalMinutes
	if intervalMin <= 0 {
		intervalMin = 60
	}
	interval := time.Duration(intervalMin) * time.Minute

	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.started = true
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = a.RunOnce(runCtx)
			}
		}
	}()
}

// Stop stops the periodic ILM background loop and waits for it to exit.
func (a *Archiver) Stop() {
	a.lifecycleMu.Lock()
	if !a.started {
		a.lifecycleMu.Unlock()
		return
	}
	cancel := a.cancel
	a.started = false
	a.cancel = nil
	a.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
}

// ResolveArchivePath safely resolves relPath strictly within the configured archive directory.
func (a *Archiver) ResolveArchivePath(relPath string) (string, error) {
	return ValidateArchiveRelPath(a.cfg.ArchiveDir, relPath)
}

// VerifyRecord checks the integrity of rec on disk and persists the resulting verify_status.
func (a *Archiver) VerifyRecord(ctx context.Context, rec model.ArchiveRecord) (string, string, error) {
	status, actualHash, verifyErr := VerifyArchiveIntegrity(a.cfg.ArchiveDir, rec)
	if status != "" && rec.ID > 0 && a.store != nil && a.store.Archives != nil {
		_ = a.store.Archives.UpdateVerifyStatus(ctx, rec.ID, status, model.FormatUTC(a.nowFunc().UTC()))
	}
	return status, actualHash, verifyErr
}

// RunOnce executes one full ILM pass: exports expired hot events into per-(UTC date, source_ip)
// gzipped NDJSON archives, deletes archived hot rows, runs incremental vacuum, and enforces
// the max_archive_mb disk quota. It returns the total number of archived events.
func (a *Archiver) RunOnce(ctx context.Context) (int, error) {
	a.runMu.Lock()
	defer a.runMu.Unlock()

	if a.store == nil || a.store.Events == nil || a.store.Archives == nil {
		return 0, errors.New("ilm: store is not initialized")
	}

	retentionDays, maxArchiveMB := a.effectivePolicy(ctx)
	nowUTC := a.nowFunc().UTC()
	cutoffUTC := model.FormatUTC(nowUTC.Add(-time.Duration(retentionDays) * 24 * time.Hour))

	totalArchived := 0
	for {
		if err := ctx.Err(); err != nil {
			return totalArchived, err
		}

		events, err := a.store.Events.FetchExpiredEvents(ctx, cutoffUTC, defaultArchiveChunkSize)
		if err != nil {
			return totalArchived, fmt.Errorf("ilm: fetch expired events: %w", err)
		}
		if len(events) == 0 {
			break
		}

		groups := make(map[archiveGroupKey][]model.SyslogEvent)
		groupOrder := make([]archiveGroupKey, 0)
		ids := make([]int64, 0, len(events))

		for _, ev := range events {
			dateStr := eventUTCDate(ev.EventTime, nowUTC)
			srcIP := strings.TrimSpace(ev.SourceIP)
			if srcIP == "" {
				srcIP = "unknown"
			}
			key := archiveGroupKey{archiveDate: dateStr, sourceIP: srcIP}
			if _, exists := groups[key]; !exists {
				groupOrder = append(groupOrder, key)
			}
			groups[key] = append(groups[key], ev)
			ids = append(ids, ev.ID)
		}

		verifiedAt := model.FormatUTC(a.nowFunc().UTC())
		for _, key := range groupOrder {
			if err := a.writeAndRecordGroup(ctx, key, groups[key], verifiedAt); err != nil {
				return totalArchived, err
			}
		}

		if err := a.store.Events.DeleteEventsByIDs(ctx, ids); err != nil {
			return totalArchived, fmt.Errorf("ilm: delete archived events: %w", err)
		}
		totalArchived += len(events)

		if len(events) < defaultArchiveChunkSize {
			break
		}
	}

	if totalArchived > 0 {
		if err := a.store.IncrementalVacuum(ctx); err != nil {
			return totalArchived, fmt.Errorf("ilm: incremental vacuum: %w", err)
		}
	}

	if err := a.enforceQuotaBytes(ctx, int64(maxArchiveMB)*bytesPerMB); err != nil {
		return totalArchived, err
	}
	return totalArchived, nil
}

func (a *Archiver) effectivePolicy(ctx context.Context) (retentionDays int, maxArchiveMB int) {
	retentionDays = a.cfg.RetentionDays
	maxArchiveMB = a.cfg.MaxArchiveMB

	if a.store != nil && a.store.Settings != nil {
		if raw, ok, err := a.store.Settings.Get(ctx, "retention_days"); err == nil && ok {
			if v, parseErr := strconv.Atoi(strings.TrimSpace(raw)); parseErr == nil {
				retentionDays = v
			}
		}
		if raw, ok, err := a.store.Settings.Get(ctx, "max_archive_mb"); err == nil && ok {
			if v, parseErr := strconv.Atoi(strings.TrimSpace(raw)); parseErr == nil && v > 0 {
				maxArchiveMB = v
			}
		}
	}

	if retentionDays < config.MinRetentionDays {
		retentionDays = config.MinRetentionDays
	} else if retentionDays > config.MaxRetentionDays {
		retentionDays = config.MaxRetentionDays
	}
	if maxArchiveMB <= 0 {
		maxArchiveMB = defaultMaxArchiveMB
	}
	return retentionDays, maxArchiveMB
}

func (a *Archiver) writeAndRecordGroup(ctx context.Context, key archiveGroupKey, newEvents []model.SyslogEvent, verifiedAtUTC string) error {
	safeIP := SanitizeIPForFilename(key.sourceIP)
	relPath := key.archiveDate + "/" + safeIP + ".ndjson.gz"

	absPath, err := ValidateArchiveRelPath(a.cfg.ArchiveDir, relPath)
	if err != nil {
		return fmt.Errorf("ilm: invalid archive path %q: %w", relPath, err)
	}

	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("ilm: create archive dir %q: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".merge-*.tmp")
	if err != nil {
		return fmt.Errorf("ilm: create temp archive file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	gzw := gzip.NewWriter(tmpFile)
	var eventCount int64

	// Preserve existing records when merging additional expired rows for the same UTC day + source IP.
	if existingCount, err := copyExistingGzipNDJSON(absPath, gzw); err != nil {
		_ = gzw.Close()
		_ = tmpFile.Close()
		return fmt.Errorf("ilm: merge existing archive %q: %w", relPath, err)
	} else {
		eventCount += existingCount
	}

	for _, ev := range newEvents {
		line, err := json.Marshal(ev)
		if err != nil {
			_ = gzw.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("ilm: marshal event %d: %w", ev.ID, err)
		}
		line = append(line, '\n')
		if _, err := gzw.Write(line); err != nil {
			_ = gzw.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("ilm: write gzip archive %q: %w", relPath, err)
		}
		eventCount++
	}

	if err := gzw.Close(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("ilm: close gzip writer %q: %w", relPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("ilm: sync temp archive %q: %w", relPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("ilm: close temp archive %q: %w", relPath, err)
	}

	info, err := os.Stat(tmpPath)
	if err != nil {
		return fmt.Errorf("ilm: stat temp archive %q: %w", relPath, err)
	}
	shaHex, err := ComputeFileSHA256(tmpPath)
	if err != nil {
		return fmt.Errorf("ilm: hash temp archive %q: %w", relPath, err)
	}

	if err := os.Rename(tmpPath, absPath); err != nil {
		return fmt.Errorf("ilm: commit archive %q: %w", relPath, err)
	}
	cleanupTmp = false

	rec := &model.ArchiveRecord{
		ArchiveDate:    key.archiveDate,
		SourceIP:       key.sourceIP,
		RelPath:        relPath,
		EventCount:     eventCount,
		SizeBytes:      info.Size(),
		SHA256Hash:     shaHex,
		CreatedAt:      verifiedAtUTC,
		LastVerifiedAt: verifiedAtUTC,
		VerifyStatus:   "ok",
	}
	if _, err := a.store.Archives.Upsert(ctx, rec); err != nil {
		return fmt.Errorf("ilm: upsert archive record %q: %w", relPath, err)
	}
	return nil
}

func copyExistingGzipNDJSON(path string, dst io.Writer) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer func() { _ = f.Close() }()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return 0, err
	}
	defer func() { _ = gzr.Close() }()

	reader := bufio.NewReaderSize(gzr, 64*1024)
	var count int64
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				if _, err := dst.Write([]byte(trimmed)); err != nil {
					return count, err
				}
				if _, err := dst.Write([]byte("\n")); err != nil {
					return count, err
				}
				count++
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return count, readErr
		}
	}
	return count, nil
}

func (a *Archiver) enforceQuotaBytes(ctx context.Context, maxBytes int64) error {
	if maxBytes <= 0 {
		return nil
	}

	totalBytes, err := a.store.Archives.TotalActiveBytes(ctx)
	if err != nil {
		return fmt.Errorf("ilm: check active archive bytes: %w", err)
	}
	if totalBytes <= maxBytes {
		return nil
	}

	active, err := a.store.Archives.ListActiveOldestFirst(ctx)
	if err != nil {
		return fmt.Errorf("ilm: list active archives for pruning: %w", err)
	}

	nowStr := model.FormatUTC(a.nowFunc().UTC())
	for _, rec := range active {
		if totalBytes <= maxBytes {
			break
		}

		absPath, err := ValidateArchiveRelPath(a.cfg.ArchiveDir, rec.RelPath)
		if err != nil {
			return fmt.Errorf("ilm: refuse to prune unsafe path %q: %w", rec.RelPath, err)
		}
		if err := os.Remove(absPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("ilm: remove pruned archive %q: %w", rec.RelPath, err)
		}

		if err := a.store.Archives.UpdateVerifyStatus(ctx, rec.ID, "pruned", nowStr); err != nil {
			return fmt.Errorf("ilm: mark archive %d pruned: %w", rec.ID, err)
		}
		totalBytes -= rec.SizeBytes
	}
	return nil
}

func eventUTCDate(eventTime string, fallback time.Time) string {
	if t, err := model.ParseUTC(eventTime); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	if len(eventTime) >= 10 {
		if t, err := time.Parse("2006-01-02", eventTime[:10]); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return fallback.UTC().Format("2006-01-02")
}
