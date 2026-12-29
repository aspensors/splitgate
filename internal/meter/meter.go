package meter

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/aspensors/splitgate/internal/rules"
	"github.com/aspensors/splitgate/internal/store"
)

type key struct {
	day    string
	peer   string
	route  string
	domain string
}

type accum struct {
	rx       int64
	tx       int64
	requests int64
}

// QuotaSnapshot captures current billing-period upstream consumption.
type QuotaSnapshot struct {
	PeriodStart     string  `json:"period_start"`
	PeriodEnd       string  `json:"period_end"`
	UsedBytes       int64   `json:"used_bytes"`
	LimitBytes      int64   `json:"limit_bytes"`
	Percent         float64 `json:"percent"`
	HardCapExceeded bool    `json:"hard_cap_exceeded"`
}

// Options configures a Meter.
type Options struct {
	LimitBytes     int64
	WarnThresholds []int
	ResetDay       int
	AggregateOnly  bool
	RetentionDays  int
	FlushInterval  time.Duration
	Now            func() time.Time
	OnAlert        func(periodStart string, threshold int, used, limit int64)
	OnError        func(err error)
}

// Meter accumulates traffic deltas in memory and flushes periodically to SQLite.
type Meter struct {
	store          *store.Store
	limitBytes     int64
	warnThresholds []int
	resetDay       int
	aggregateOnly  bool
	retentionDays  int
	flushInterval  time.Duration
	now            func() time.Time
	onAlert        func(periodStart string, threshold int, used, limit int64)
	onError        func(err error)

	mu             sync.Mutex
	pending        map[key]accum
	periodStart    string
	periodEnd      string
	periodUpstream int64
	alerted        map[int]bool
	lastPruneDay   string
}

// New initializes a Meter and seeds period upstream usage from store.
func New(ctx context.Context, st *store.Store, opts Options) (*Meter, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	flush := opts.FlushInterval
	if flush <= 0 {
		flush = 10 * time.Second
	}
	resetDay := opts.ResetDay
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	thresholds := normalizeThresholds(opts.WarnThresholds)
	start, end := store.PeriodBounds(nowFn(), resetDay)

	var seeded int64
	if st != nil {
		var err error
		seeded, err = st.RouteTotal(ctx, start, end, string(rules.ActionUpstream))
		if err != nil {
			return nil, err
		}
	}

	return &Meter{
		store:          st,
		limitBytes:     opts.LimitBytes,
		warnThresholds: thresholds,
		resetDay:       resetDay,
		aggregateOnly:  opts.AggregateOnly,
		retentionDays:  opts.RetentionDays,
		flushInterval:  flush,
		now:            nowFn,
		onAlert:        opts.OnAlert,
		onError:        opts.OnError,
		pending:        make(map[key]accum),
		periodStart:    start,
		periodEnd:      end,
		periodUpstream: seeded,
		alerted:        make(map[int]bool),
	}, nil
}

func normalizeThresholds(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, t := range in {
		if t >= 1 && t <= 100 && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Ints(out)
	return out
}

func (m *Meter) ensurePeriodLocked(now time.Time) {
	start, end := store.PeriodBounds(now, m.resetDay)
	if start != m.periodStart {
		m.periodStart = start
		m.periodEnd = end
		m.periodUpstream = 0
		m.alerted = make(map[int]bool)
	}
}

// Add records bytes and request count for a completed connection or blocked request.
func (m *Meter) Add(peer, route, domain string, rx, tx, requests int64) {
	if peer == "" {
		peer = "local"
	}
	if m.aggregateOnly {
		domain = ""
	} else {
		domain = rules.NormalizeHost(domain)
	}
	if rx < 0 {
		rx = 0
	}
	if tx < 0 {
		tx = 0
	}
	if requests < 0 {
		requests = 0
	}

	now := m.now()
	day := now.UTC().Format("2006-01-02")

	var alerts []int
	var periodStart string
	var used, limit int64

	m.mu.Lock()
	m.ensurePeriodLocked(now)
	k := key{day: day, peer: peer, route: route, domain: domain}
	cur := m.pending[k]
	cur.rx += rx
	cur.tx += tx
	cur.requests += requests
	m.pending[k] = cur

	if route == string(rules.ActionUpstream) {
		m.periodUpstream += rx + tx
		if m.limitBytes > 0 && len(m.warnThresholds) > 0 {
			for _, t := range m.warnThresholds {
				if !m.alerted[t] && exceedsPercent(m.periodUpstream, m.limitBytes, t) {
					m.alerted[t] = true
					alerts = append(alerts, t)
				}
			}
			periodStart = m.periodStart
			used = m.periodUpstream
			limit = m.limitBytes
		}
	}
	m.mu.Unlock()

	if m.onAlert != nil {
		for _, t := range alerts {
			m.onAlert(periodStart, t, used, limit)
		}
	}
}

func exceedsPercent(used, limit int64, pct int) bool {
	if limit <= 0 {
		return false
	}
	return float64(used)*100 >= float64(limit)*float64(pct)
}

// QuotaStatus returns the live snapshot for the current billing cycle.
func (m *Meter) QuotaStatus() QuotaSnapshot {
	now := m.now()
	m.mu.Lock()
	m.ensurePeriodLocked(now)
	snap := QuotaSnapshot{
		PeriodStart: m.periodStart,
		PeriodEnd:   m.periodEnd,
		UsedBytes:   m.periodUpstream,
		LimitBytes:  m.limitBytes,
	}
	m.mu.Unlock()
	if snap.LimitBytes > 0 {
		snap.Percent = float64(snap.UsedBytes) * 100 / float64(snap.LimitBytes)
		snap.HardCapExceeded = snap.UsedBytes >= snap.LimitBytes
	}
	return snap
}

// IsHardCapExceeded reports whether upstream usage reached or exceeded the configured monthly limit.
func (m *Meter) IsHardCapExceeded() bool {
	if m.limitBytes <= 0 {
		return false
	}
	return m.QuotaStatus().HardCapExceeded
}

// Flush writes all pending deltas to SQLite. On failure, deltas are merged back so no bytes are lost.
func (m *Meter) Flush(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	if len(m.pending) == 0 {
		m.mu.Unlock()
		return nil
	}
	batch := make([]store.TrafficDelta, 0, len(m.pending))
	swapped := m.pending
	m.pending = make(map[key]accum)
	m.mu.Unlock()

	for k, v := range swapped {
		batch = append(batch, store.TrafficDelta{
			Day:      k.day,
			Peer:     k.peer,
			Route:    k.route,
			Domain:   k.domain,
			RXBytes:  v.rx,
			TXBytes:  v.tx,
			Requests: v.requests,
		})
	}
	if err := m.store.RecordBatch(ctx, batch); err != nil {
		m.mu.Lock()
		for k, v := range swapped {
			cur := m.pending[k]
			cur.rx += v.rx
			cur.tx += v.tx
			cur.requests += v.requests
			m.pending[k] = cur
		}
		m.mu.Unlock()
		return err
	}
	return nil
}

// Run flushes periodically and prunes expired records once per UTC day until ctx is canceled.
func (m *Meter) Run(ctx context.Context) {
	ticker := time.NewTicker(m.flushInterval)
	defer ticker.Stop()

	m.maybePrune(ctx)
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := m.Flush(fctx); err != nil && m.onError != nil {
				m.onError(err)
			}
			cancel()
			return
		case <-ticker.C:
			if err := m.Flush(ctx); err != nil && m.onError != nil {
				m.onError(err)
			}
			m.maybePrune(ctx)
		}
	}
}

func (m *Meter) maybePrune(ctx context.Context) {
	if m.store == nil || m.retentionDays <= 0 {
		return
	}
	now := m.now()
	today := now.UTC().Format("2006-01-02")
	m.mu.Lock()
	if m.lastPruneDay == today {
		m.mu.Unlock()
		return
	}
	m.lastPruneDay = today
	m.mu.Unlock()

	if _, err := m.store.Prune(ctx, m.retentionDays, now); err != nil && m.onError != nil {
		m.onError(err)
	}
}
