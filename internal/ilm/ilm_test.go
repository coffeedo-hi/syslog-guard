package ilm

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

func openTestArchiver(t *testing.T, retentionDays, maxArchiveMB int) (*Archiver, *storage.Store, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	archiveDir := filepath.Join(dir, "archives")

	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := config.StorageConfig{
		DBPath:             dbPath,
		ArchiveDir:         archiveDir,
		RetentionDays:      retentionDays,
		MaxArchiveMB:       maxArchiveMB,
		ILMIntervalMinutes: 60,
	}
	return NewArchiver(cfg, store), store, archiveDir
}

func readGzipNDJSON(t *testing.T, path string) []model.SyslogEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open archive %q: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader %q: %v", path, err)
	}
	defer func() { _ = gzr.Close() }()

	var out []model.SyslogEvent
	sc := bufio.NewScanner(gzr)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev model.SyslogEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal ndjson line: %v", err)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan gzip ndjson: %v", err)
	}
	return out
}

func TestSanitizeIPForFilename(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.168.1.1", "192.168.1.1"},
		{"2001:db8::1", "2001_db8__1"},
		{"../../evil", "____e___"},
		{"", "unknown"},
		{".", "unknown"},
		{"..", "unknown"},
		{"10.0.0.1/../../etc", "10.0.0.1_____e_c"},
	}

	for _, tc := range cases {
		got := SanitizeIPForFilename(tc.in)
		if strings.Contains(got, "..") || strings.ContainsAny(got, `/\:*?"<>|`) {
			t.Fatalf("SanitizeIPForFilename(%q) returned unsafe value %q", tc.in, got)
		}
		if got != tc.want {
			t.Fatalf("SanitizeIPForFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateArchiveRelPath(t *testing.T) {
	base := t.TempDir()

	rejected := []string{
		"",
		"../secret",
		"..\\..\\Windows\\win.ini",
		"2026-12-01/../../secret.gz",
		"C:\\Windows\\win.ini",
		"C:/Windows/win.ini",
		"\\etc\\passwd",
		"/etc/passwd",
		"2026-12-01/file\x00.ndjson.gz",
		"2026-12-01/file.ndjson.gz:stream",
		".",
	}
	for _, p := range rejected {
		if _, err := ValidateArchiveRelPath(base, p); err == nil {
			t.Fatalf("expected ValidateArchiveRelPath(%q) to fail", p)
		}
	}

	allowed := "2026-12-01/192.168.1.1.ndjson.gz"
	abs, err := ValidateArchiveRelPath(base, allowed)
	if err != nil {
		t.Fatalf("expected %q to be allowed, got err: %v", allowed, err)
	}
	expected := filepath.Join(base, "2026-12-01", "192.168.1.1.ndjson.gz")
	if filepath.Clean(abs) != filepath.Clean(expected) {
		t.Fatalf("got %q, want %q", abs, expected)
	}
}

func TestArchiverRunOnceVerifyTamperMissingAndMerge(t *testing.T) {
	ctx := context.Background()
	arch, store, archiveDir := openTestArchiver(t, 14, 100)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	arch.nowFunc = func() time.Time { return now }

	oldDay := now.Add(-20 * 24 * time.Hour) // 2026-11-30
	recentDay := now.Add(-2 * 24 * time.Hour)

	batch1 := []*model.SyslogEvent{
		{
			ReceivedAt:  model.FormatUTC(oldDay),
			EventTime:   model.FormatUTC(oldDay.Add(1 * time.Minute)),
			SourceIP:    "192.168.1.10",
			Vendor:      model.VendorFortinet,
			SummaryZH:   "舊事件一",
			RiskLevelZH: model.RiskWarning,
			CategoryZH:  model.CatSecurityBlock,
		},
		{
			ReceivedAt:  model.FormatUTC(oldDay),
			EventTime:   model.FormatUTC(oldDay.Add(2 * time.Minute)),
			SourceIP:    "192.168.1.10",
			Vendor:      model.VendorFortinet,
			SummaryZH:   "舊事件二",
			RiskLevelZH: model.RiskNotice,
			CategoryZH:  model.CatNetwork,
		},
		{
			ReceivedAt:  model.FormatUTC(recentDay),
			EventTime:   model.FormatUTC(recentDay),
			SourceIP:    "192.168.1.10",
			Vendor:      model.VendorFortinet,
			SummaryZH:   "近期事件保留",
			RiskLevelZH: model.RiskNormal,
			CategoryZH:  model.CatNetwork,
		},
	}
	if err := store.Events.InsertBatch(ctx, batch1); err != nil {
		t.Fatalf("insert batch1: %v", err)
	}

	n1, err := arch.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce #1: %v", err)
	}
	if n1 != 2 {
		t.Fatalf("expected 2 archived events on run #1, got %d", n1)
	}

	// Verify only recent event remains in hot DB.
	hot, total, err := store.Events.QueryEvents(ctx, model.EventFilter{Limit: 10})
	if err != nil {
		t.Fatalf("query hot events: %v", err)
	}
	if total != 1 || hot[0].SummaryZH != "近期事件保留" {
		t.Fatalf("expected 1 recent event remaining, got total=%d events=%+v", total, hot)
	}

	// Insert another expired event for the same UTC day + source IP and verify merge.
	batch2 := []*model.SyslogEvent{
		{
			ReceivedAt:  model.FormatUTC(oldDay),
			EventTime:   model.FormatUTC(oldDay.Add(5 * time.Minute)),
			SourceIP:    "192.168.1.10",
			Vendor:      model.VendorFortinet,
			SummaryZH:   "舊事件三（合併）",
			RiskLevelZH: model.RiskDanger,
			CategoryZH:  model.CatSecurityBlock,
		},
	}
	if err := store.Events.InsertBatch(ctx, batch2); err != nil {
		t.Fatalf("insert batch2: %v", err)
	}

	n2, err := arch.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce #2: %v", err)
	}
	if n2 != 1 {
		t.Fatalf("expected 1 archived event on run #2, got %d", n2)
	}

	records, err := store.Archives.List(ctx, 10)
	if err != nil {
		t.Fatalf("list archives: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 merged archive record, got %d", len(records))
	}
	rec := records[0]
	if rec.EventCount != 3 {
		t.Fatalf("expected merged event_count=3, got %d", rec.EventCount)
	}

	absPath, err := arch.ResolveArchivePath(rec.RelPath)
	if err != nil {
		t.Fatalf("ResolveArchivePath: %v", err)
	}
	if !strings.HasPrefix(absPath, filepath.Clean(archiveDir)) {
		t.Fatalf("resolved path outside archiveDir: %q", absPath)
	}

	evs := readGzipNDJSON(t, absPath)
	if len(evs) != 3 {
		t.Fatalf("expected 3 events inside merged .gz, got %d", len(evs))
	}

	// Verify OK.
	status, actualHash, err := arch.VerifyRecord(ctx, rec)
	if err != nil || status != "ok" || actualHash != rec.SHA256Hash {
		t.Fatalf("expected verify ok, got status=%q hash=%q err=%v", status, actualHash, err)
	}

	// Tamper a byte -> tampered.
	data, err := os.ReadFile(absPath)
	if err != nil {
		t.Fatalf("read archive for tamper: %v", err)
	}
	data[len(data)-1] ^= 0xFF
	if err := os.WriteFile(absPath, data, 0o644); err != nil {
		t.Fatalf("write tampered archive: %v", err)
	}
	status, _, err = arch.VerifyRecord(ctx, rec)
	if err != nil || status != "tampered" {
		t.Fatalf("expected tampered, got status=%q err=%v", status, err)
	}
	updatedRec, _ := store.Archives.Get(ctx, rec.ID)
	if updatedRec.VerifyStatus != "tampered" {
		t.Fatalf("expected DB verify_status=tampered, got %q", updatedRec.VerifyStatus)
	}

	// Delete file -> missing.
	if err := os.Remove(absPath); err != nil {
		t.Fatalf("remove archive: %v", err)
	}
	status, _, err = arch.VerifyRecord(ctx, *updatedRec)
	if err != nil || status != "missing" {
		t.Fatalf("expected missing, got status=%q err=%v", status, err)
	}
}

func TestArchiverRetentionClampingAndQuotaPruning(t *testing.T) {
	ctx := context.Background()
	arch, store, archiveDir := openTestArchiver(t, 14, 100)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	arch.nowFunc = func() time.Time { return now }

	// Setting retention_days=2 must be clamped to MinRetentionDays (7).
	if err := store.Settings.Set(ctx, "retention_days", "2"); err != nil {
		t.Fatalf("set retention_days: %v", err)
	}
	day5Ago := now.Add(-5 * 24 * time.Hour)
	day8Ago := now.Add(-8 * 24 * time.Hour)
	if err := store.Events.InsertBatch(ctx, []*model.SyslogEvent{
		{ReceivedAt: model.FormatUTC(day5Ago), EventTime: model.FormatUTC(day5Ago), SourceIP: "10.0.0.5", SummaryZH: "保留5天"},
		{ReceivedAt: model.FormatUTC(day8Ago), EventTime: model.FormatUTC(day8Ago), SourceIP: "10.0.0.8", SummaryZH: "歸檔8天"},
	}); err != nil {
		t.Fatalf("insert retention test events: %v", err)
	}

	archived, err := arch.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce retention clamp: %v", err)
	}
	if archived != 1 {
		t.Fatalf("expected only 8-day-old event archived (retention clamped to 7), got %d", archived)
	}

	// Quota pruning: create oldest & newer archive records totaling > 1000 bytes, enforce 1000-byte cap.
	oldRel := "2026-11-01/10.0.0.1.ndjson.gz"
	newRel := "2026-11-02/10.0.0.2.ndjson.gz"
	oldAbs := filepath.Join(archiveDir, "2026-11-01", "10.0.0.1.ndjson.gz")
	newAbs := filepath.Join(archiveDir, "2026-11-02", "10.0.0.2.ndjson.gz")
	_ = os.MkdirAll(filepath.Dir(oldAbs), 0o755)
	_ = os.MkdirAll(filepath.Dir(newAbs), 0o755)
	_ = os.WriteFile(oldAbs, make([]byte, 800), 0o644)
	_ = os.WriteFile(newAbs, make([]byte, 700), 0o644)

	oldRec := &model.ArchiveRecord{
		ArchiveDate:  "2026-11-01",
		SourceIP:     "10.0.0.1",
		RelPath:      oldRel,
		EventCount:   10,
		SizeBytes:    800,
		SHA256Hash:   strings.Repeat("a", 64),
		CreatedAt:    model.FormatUTC(now.Add(-40 * 24 * time.Hour)),
		VerifyStatus: "ok",
	}
	newRec := &model.ArchiveRecord{
		ArchiveDate:  "2026-11-02",
		SourceIP:     "10.0.0.2",
		RelPath:      newRel,
		EventCount:   10,
		SizeBytes:    700,
		SHA256Hash:   strings.Repeat("b", 64),
		CreatedAt:    model.FormatUTC(now.Add(-39 * 24 * time.Hour)),
		VerifyStatus: "ok",
	}
	if _, err := store.Archives.Upsert(ctx, oldRec); err != nil {
		t.Fatalf("upsert oldRec: %v", err)
	}
	if _, err := store.Archives.Upsert(ctx, newRec); err != nil {
		t.Fatalf("upsert newRec: %v", err)
	}

	if err := arch.enforceQuotaBytes(ctx, 1000); err != nil {
		t.Fatalf("enforceQuotaBytes: %v", err)
	}

	gotOld, _ := store.Archives.Get(ctx, oldRec.ID)
	gotNew, _ := store.Archives.Get(ctx, newRec.ID)
	if gotOld.VerifyStatus != "pruned" {
		t.Fatalf("expected oldest archive pruned, got %q", gotOld.VerifyStatus)
	}
	if _, err := os.Stat(oldAbs); !os.IsNotExist(err) {
		t.Fatalf("expected oldest archive file deleted, stat err=%v", err)
	}
	if gotNew.VerifyStatus == "pruned" {
		t.Fatalf("expected newer archive retained, got pruned")
	}
	if _, err := os.Stat(newAbs); err != nil {
		t.Fatalf("expected newer archive file to exist, stat err=%v", err)
	}

	// Verify pruned record returns "pruned" without error.
	st, _, err := arch.VerifyRecord(ctx, *gotOld)
	if err != nil || st != "pruned" {
		t.Fatalf("expected VerifyRecord on pruned record -> pruned, got %q err=%v", st, err)
	}

	// Also verify large setting override max_archive_mb doesn't break RunOnce.
	if err := store.Settings.Set(ctx, "max_archive_mb", fmt.Sprintf("%d", 512)); err != nil {
		t.Fatalf("set max_archive_mb: %v", err)
	}
	if _, err := arch.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce with max_archive_mb override: %v", err)
	}
}
