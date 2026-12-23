package web

import (
	"context"

	"syslog-guard/internal/ingest"
	"syslog-guard/internal/model"
)

// PipelineStatsProvider supplies live ingestion pipeline counters for the dashboard.
type PipelineStatsProvider interface {
	Stats() ingest.PipelineStats
}

// AlertService handles alert rule reloads and test notifications triggered from the web UI.
type AlertService interface {
	ReloadRules(ctx context.Context) error
	SendTestNotification(ctx context.Context, channel, template string) error
}

// ArchiveService handles cold archive execution, integrity verification, and safe path resolution.
type ArchiveService interface {
	RunOnce(ctx context.Context) (int, error)
	VerifyRecord(ctx context.Context, rec model.ArchiveRecord) (string, string, error)
	ResolveArchivePath(relPath string) (string, error)
}
