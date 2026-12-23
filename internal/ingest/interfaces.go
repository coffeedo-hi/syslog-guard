package ingest

import (
	"context"

	"syslog-guard/internal/model"
)

const (
	defaultMaxPacketBytes = 65536
	defaultQueueCapacity  = 16384
	defaultWorkers        = 4
	defaultBatchSize      = 500
	defaultBatchFlushMS   = 500
	defaultIdleTimeoutSec = 60
)

// ParserFunc converts a raw syslog packet into a normalized SyslogEvent.
// Returning nil skips the packet without notifying observers or writing to storage.
type ParserFunc func(model.RawPacket) *model.SyslogEvent

// BatchWriter persists a batch of parsed syslog events.
type BatchWriter interface {
	InsertBatch(ctx context.Context, events []*model.SyslogEvent) error
}

// EventObserver receives each parsed syslog event after parsing.
type EventObserver interface {
	OnEvent(ev *model.SyslogEvent)
}

// DroppedSink persists increments to the dropped events counter.
type DroppedSink interface {
	AddDropped(ctx context.Context, delta int64) error
}

// PipelineStats represents a point-in-time snapshot of ingestion pipeline counters.
type PipelineStats struct {
	QueueDepth    int
	QueueCapacity int
	DroppedCount  int64
	ReceivedCount int64
	WrittenCount  int64
}
