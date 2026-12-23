package ingest

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
)

const defaultWriteTimeout = 10 * time.Second

// Pipeline buffers raw syslog packets, parses them on a worker pool, notifies observers,
// and flushes normalized events in batches to a BatchWriter.
type Pipeline struct {
	parser             ParserFunc
	writer             BatchWriter
	droppedSink        DroppedSink
	workers            int
	batchSize          int
	batchFlushInterval time.Duration
	writeTimeout       time.Duration

	rawCh   chan model.RawPacket
	eventCh chan *model.SyslogEvent

	mu        sync.RWMutex
	accepting bool
	started   bool
	stopped   bool

	obsMu     sync.RWMutex
	observers []EventObserver

	workersWG sync.WaitGroup
	flusherWG sync.WaitGroup
	doneCh    chan struct{}

	receivedCount  atomic.Int64
	droppedCount   atomic.Int64
	pendingDropped atomic.Int64
	writtenCount   atomic.Int64
}

// NewPipeline constructs a Pipeline with safe defaults for non-positive configuration values.
func NewPipeline(cfg config.IngestConfig, parser ParserFunc, writer BatchWriter, droppedSink DroppedSink, observers ...EventObserver) *Pipeline {
	queueCap := cfg.QueueCapacity
	if queueCap <= 0 {
		queueCap = defaultQueueCapacity
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	flushMS := cfg.BatchFlushMS
	if flushMS <= 0 {
		flushMS = defaultBatchFlushMS
	}

	var filteredObs []EventObserver
	for _, obs := range observers {
		if obs != nil {
			filteredObs = append(filteredObs, obs)
		}
	}

	return &Pipeline{
		parser:             parser,
		writer:             writer,
		droppedSink:        droppedSink,
		workers:            workers,
		batchSize:          batchSize,
		batchFlushInterval: time.Duration(flushMS) * time.Millisecond,
		writeTimeout:       defaultWriteTimeout,
		rawCh:              make(chan model.RawPacket, queueCap),
		eventCh:            make(chan *model.SyslogEvent, queueCap),
		accepting:          true,
		observers:          filteredObs,
		doneCh:             make(chan struct{}),
	}
}

// AddObserver registers an additional EventObserver in a concurrency-safe manner.
func (p *Pipeline) AddObserver(obs EventObserver) {
	if obs == nil {
		return
	}
	p.obsMu.Lock()
	next := make([]EventObserver, len(p.observers)+1)
	copy(next, p.observers)
	next[len(p.observers)] = obs
	p.observers = next
	p.obsMu.Unlock()
}

// Start launches the parser worker pool and batch flusher goroutine. It is idempotent.
func (p *Pipeline) Start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started || p.stopped {
		return
	}
	p.started = true
	p.accepting = true

	p.flusherWG.Add(1)
	go p.flushLoop()

	for i := 0; i < p.workers; i++ {
		p.workersWG.Add(1)
		go p.workerLoop()
	}

	// Coordinator goroutine waits for workers to drain rawCh, closes eventCh,
	// then waits for flusher to drain 100% of remaining events before signaling doneCh.
	go func() {
		p.workersWG.Wait()
		close(p.eventCh)
		p.flusherWG.Wait()
		close(p.doneCh)
	}()
}

// Enqueue attempts a non-blocking push onto the bounded raw packet queue.
// When the queue is full, it increments DroppedCount and pendingDropped and returns false.
func (p *Pipeline) Enqueue(pkt model.RawPacket) bool {
	p.mu.RLock()
	if !p.accepting {
		p.mu.RUnlock()
		return false
	}
	p.receivedCount.Add(1)
	select {
	case p.rawCh <- pkt:
		p.mu.RUnlock()
		return true
	default:
		p.mu.RUnlock()
		p.droppedCount.Add(1)
		p.pendingDropped.Add(1)
		return false
	}
}

// Stats returns a snapshot of pipeline queue depth, capacity, and cumulative counters.
func (p *Pipeline) Stats() PipelineStats {
	return PipelineStats{
		QueueDepth:    len(p.rawCh),
		QueueCapacity: cap(p.rawCh),
		DroppedCount:  p.droppedCount.Load(),
		ReceivedCount: p.receivedCount.Load(),
		WrittenCount:  p.writtenCount.Load(),
	}
}

// Shutdown stops accepting new packets, drains all accepted packets through workers and the flusher,
// persists any remaining dropped count delta, and waits up to ctx deadline.
func (p *Pipeline) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	if !p.stopped {
		p.accepting = false
		p.stopped = true
		close(p.rawCh)
		if !p.started {
			// Pipeline was never started: still drain dropped count and mark done.
			close(p.eventCh)
			p.mu.Unlock()
			p.flushDropped()
			close(p.doneCh)
			return nil
		}
	}
	p.mu.Unlock()

	select {
	case <-p.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pipeline) workerLoop() {
	defer p.workersWG.Done()

	for pkt := range p.rawCh {
		if p.parser == nil {
			continue
		}
		ev := p.parser(pkt)
		if ev == nil {
			continue
		}

		p.obsMu.RLock()
		obsList := p.observers
		p.obsMu.RUnlock()
		for _, obs := range obsList {
			obs.OnEvent(ev)
		}

		// Blocking send preserves 100% of accepted events during shutdown and propagates
		// writer backpressure upstream to rawCh so Enqueue drops excess packets cleanly.
		p.eventCh <- ev
	}
}

func (p *Pipeline) flushLoop() {
	defer p.flusherWG.Done()

	batch := make([]*model.SyslogEvent, 0, p.batchSize)
	ticker := time.NewTicker(p.batchFlushInterval)
	defer ticker.Stop()

	for {
		select {
		case ev, ok := <-p.eventCh:
			if !ok {
				if len(batch) > 0 {
					p.flushBatch(batch)
				}
				p.flushDropped()
				return
			}
			if ev == nil {
				continue
			}
			batch = append(batch, ev)
			if len(batch) >= p.batchSize {
				p.flushBatch(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				p.flushBatch(batch)
				batch = batch[:0]
			}
			p.flushDropped()
		}
	}
}

func (p *Pipeline) flushBatch(batch []*model.SyslogEvent) {
	if len(batch) == 0 || p.writer == nil {
		return
	}

	toWrite := make([]*model.SyslogEvent, len(batch))
	copy(toWrite, batch)

	ctx, cancel := context.WithTimeout(context.Background(), p.writeTimeout)
	defer cancel()

	if err := p.writer.InsertBatch(ctx, toWrite); err != nil {
		slog.Error("ingest pipeline: insert batch failed", "count", len(toWrite), "err", err)
		return
	}
	p.writtenCount.Add(int64(len(toWrite)))
}

func (p *Pipeline) flushDropped() {
	if p.droppedSink == nil {
		return
	}
	delta := p.pendingDropped.Swap(0)
	if delta <= 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), p.writeTimeout)
	defer cancel()

	if err := p.droppedSink.AddDropped(ctx, delta); err != nil {
		// Restore delta so a future flush retries persisting it.
		p.pendingDropped.Add(delta)
		slog.Error("ingest pipeline: persist dropped count failed", "delta", delta, "err", err)
	}
}
