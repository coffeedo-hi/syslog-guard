package alert

import (
	"context"
	"math"
	"sync"
	"time"

	"syslog-guard/internal/model"
	"syslog-guard/internal/storage"
)

const (
	defaultMaxTrackedDevices = 4096
	epsWindowDuration        = 60 * time.Second
	maxEPSHistorySamples     = 6000
	defaultFlushInterval     = 500 * time.Millisecond
)

type deviceTracker struct {
	hostname        string
	vendor          string
	product         string
	lastSeen        time.Time
	pendingEvents   int64
	recentTimes     []time.Time
	dirty           bool
	offlineNotified bool
	status          string
}

type deviceFlushSnapshot struct {
	sourceIP      string
	hostname      string
	vendor        string
	product       string
	lastSeen      time.Time
	pendingEvents int64
	eps           float64
	status        string
}

// HeartbeatMonitor tracks per-device activity, event rates (EPS), and online/offline
// status transitions in memory and periodically syncs with storage.DevicesRepo.
type HeartbeatMonitor struct {
	checkInterval time.Duration
	flushInterval time.Duration
	devices       *storage.DevicesRepo
	onOffline     func(context.Context, model.Device)

	mu              sync.Mutex
	trackers        map[string]*deviceTracker
	notifiedOffline map[string]bool
	maxTrackers     int
	nowFunc         func() time.Time
	newDeviceCh     chan struct{}

	lifecycleMu sync.Mutex
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	started     bool
}

// NewHeartbeatMonitor constructs a HeartbeatMonitor checking device liveness every checkInterval.
func NewHeartbeatMonitor(checkInterval time.Duration, devices *storage.DevicesRepo, onOffline func(context.Context, model.Device)) *HeartbeatMonitor {
	if checkInterval <= 0 {
		checkInterval = 60 * time.Second
	}
	flushInterval := defaultFlushInterval
	if checkInterval < flushInterval {
		flushInterval = checkInterval
	}
	return &HeartbeatMonitor{
		checkInterval:   checkInterval,
		flushInterval:   flushInterval,
		devices:         devices,
		onOffline:       onOffline,
		trackers:        make(map[string]*deviceTracker),
		notifiedOffline: make(map[string]bool),
		maxTrackers:     defaultMaxTrackedDevices,
		nowFunc:         time.Now,
		newDeviceCh:     make(chan struct{}, 1),
	}
}

// OnEvent updates in-memory heartbeat state for ev.SourceIP.
// It implements ingest.EventObserver and performs zero blocking I/O.
func (m *HeartbeatMonitor) OnEvent(ev *model.SyslogEvent) {
	if ev == nil || ev.SourceIP == "" {
		return
	}

	evTime := m.eventTimestamp(ev)
	shouldSignal := false

	m.mu.Lock()
	tr, exists := m.trackers[ev.SourceIP]
	if !exists {
		if len(m.trackers) >= m.maxTrackers {
			m.evictOldestTrackerLocked()
		}
		tr = &deviceTracker{status: "online"}
		m.trackers[ev.SourceIP] = tr
		shouldSignal = true
	}

	if ev.SourceHost != "" {
		tr.hostname = ev.SourceHost
	}
	if ev.Vendor != "" {
		tr.vendor = ev.Vendor
	}
	if ev.Product != "" {
		tr.product = ev.Product
	}
	if tr.lastSeen.IsZero() || evTime.After(tr.lastSeen) {
		tr.lastSeen = evTime
	}

	if tr.offlineNotified || tr.status == "offline" || m.notifiedOffline[ev.SourceIP] {
		shouldSignal = true
	}
	tr.pendingEvents++
	tr.dirty = true
	tr.status = "online"
	tr.offlineNotified = false
	delete(m.notifiedOffline, ev.SourceIP)

	cutoff := evTime.Add(-epsWindowDuration)
	tr.recentTimes = pruneTimes(tr.recentTimes, cutoff)
	tr.recentTimes = append(tr.recentTimes, evTime)
	if len(tr.recentTimes) > maxEPSHistorySamples {
		tr.recentTimes = tr.recentTimes[len(tr.recentTimes)-maxEPSHistorySamples:]
	}
	m.mu.Unlock()

	if shouldSignal && m.newDeviceCh != nil {
		select {
		case m.newDeviceCh <- struct{}{}:
		default:
		}
	}
}

// Start begins the periodic heartbeat flush and offline check loop.
func (m *HeartbeatMonitor) Start(ctx context.Context) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.started {
		return
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.started = true
	m.wg.Add(1)
	go m.loop(runCtx)
}

// Stop stops the background heartbeat loop and waits for it to exit.
func (m *HeartbeatMonitor) Stop() {
	m.lifecycleMu.Lock()
	if !m.started {
		m.lifecycleMu.Unlock()
		return
	}
	cancel := m.cancel
	m.started = false
	m.cancel = nil
	m.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *HeartbeatMonitor) loop(ctx context.Context) {
	defer m.wg.Done()
	checkTicker := time.NewTicker(m.checkInterval)
	defer checkTicker.Stop()

	flushInterval := m.flushInterval
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}
	flushTicker := time.NewTicker(flushInterval)
	defer flushTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			m.FlushNow(flushCtx, m.nowFunc().UTC())
			cancel()
			return
		case <-m.newDeviceCh:
			m.FlushNow(ctx, m.nowFunc().UTC())
		case now := <-flushTicker.C:
			m.FlushNow(ctx, now.UTC())
		case now := <-checkTicker.C:
			m.CheckOnce(ctx, now.UTC())
		}
	}
}

// FlushNow persists pending in-memory device heartbeat counters and EPS values to storage.
func (m *HeartbeatMonitor) FlushNow(ctx context.Context, now time.Time) {
	if m.devices == nil {
		return
	}
	nowUTC := now.UTC()
	cutoff := nowUTC.Add(-epsWindowDuration)

	m.mu.Lock()
	var snapshots []deviceFlushSnapshot
	for ip, tr := range m.trackers {
		tr.recentTimes = pruneTimes(tr.recentTimes, cutoff)
		eps := math.Round((float64(len(tr.recentTimes))/epsWindowDuration.Seconds())*100) / 100
		if tr.dirty || tr.pendingEvents > 0 {
			snapshots = append(snapshots, deviceFlushSnapshot{
				sourceIP:      ip,
				hostname:      tr.hostname,
				vendor:        tr.vendor,
				product:       tr.product,
				lastSeen:      tr.lastSeen,
				pendingEvents: tr.pendingEvents,
				eps:           eps,
				status:        tr.status,
			})
			tr.pendingEvents = 0
			tr.dirty = false
		}
	}
	m.mu.Unlock()

	for _, s := range snapshots {
		_ = m.devices.UpsertHeartbeat(
			ctx,
			s.sourceIP,
			s.hostname,
			s.vendor,
			s.product,
			model.FormatUTC(s.lastSeen),
			s.pendingEvents,
			s.eps,
			s.status,
		)
	}
}

// CheckOnce flushes heartbeat counters and checks all registered devices for timeout/recovery.
func (m *HeartbeatMonitor) CheckOnce(ctx context.Context, now time.Time) {
	nowUTC := now.UTC()
	m.FlushNow(ctx, nowUTC)

	if m.devices == nil {
		return
	}
	devs, err := m.devices.List(ctx)
	if err != nil {
		return
	}

	nowStr := model.FormatUTC(nowUTC)
	for _, dev := range devs {
		if dev.HeartbeatTimeoutSec <= 0 || dev.Muted {
			continue
		}
		lastSeen, err := model.ParseUTC(dev.LastSeen)
		if err != nil {
			continue
		}

		timeout := time.Duration(dev.HeartbeatTimeoutSec) * time.Second
		if nowUTC.Sub(lastSeen) > timeout {
			if dev.Status != "offline" {
				_ = m.devices.SetStatus(ctx, dev.SourceIP, "offline", nowStr)
				dev.Status = "offline"
			}

			m.mu.Lock()
			alreadyNotified := m.notifiedOffline[dev.SourceIP]
			if !alreadyNotified {
				m.notifiedOffline[dev.SourceIP] = true
				if tr, ok := m.trackers[dev.SourceIP]; ok {
					tr.status = "offline"
					tr.offlineNotified = true
				}
			}
			m.mu.Unlock()

			if !alreadyNotified && m.onOffline != nil {
				m.onOffline(ctx, dev)
			}
		} else {
			m.mu.Lock()
			delete(m.notifiedOffline, dev.SourceIP)
			if tr, ok := m.trackers[dev.SourceIP]; ok {
				tr.status = "online"
				tr.offlineNotified = false
			}
			m.mu.Unlock()

			if dev.Status == "offline" {
				_ = m.devices.SetStatus(ctx, dev.SourceIP, "online", nowStr)
			}
		}
	}
}

func (m *HeartbeatMonitor) eventTimestamp(ev *model.SyslogEvent) time.Time {
	if ev.ReceivedAt != "" {
		if t, err := model.ParseUTC(ev.ReceivedAt); err == nil {
			return t
		}
	}
	if ev.EventTime != "" {
		if t, err := model.ParseUTC(ev.EventTime); err == nil {
			return t
		}
	}
	return m.nowFunc().UTC()
}

func (m *HeartbeatMonitor) evictOldestTrackerLocked() {
	var (
		oldestIP   string
		oldestTime time.Time
		hasOldest  bool
	)
	for ip, tr := range m.trackers {
		if !hasOldest || tr.lastSeen.Before(oldestTime) {
			oldestIP = ip
			oldestTime = tr.lastSeen
			hasOldest = true
		}
	}
	if hasOldest {
		delete(m.trackers, oldestIP)
	}
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	if idx >= len(ts) {
		return ts[:0]
	}
	return append([]time.Time(nil), ts[idx:]...)
}
