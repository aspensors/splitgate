package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// TrafficDelta represents aggregated bytes/requests for a single key to upsert.
type TrafficDelta struct {
	Day      string
	Peer     string
	Route    string
	Domain   string
	RXBytes  int64
	TXBytes  int64
	Requests int64
}

// RouteTotals holds bytes and request counts for a route.
type RouteTotals struct {
	RXBytes  int64 `json:"rx_bytes"`
	TXBytes  int64 `json:"tx_bytes"`
	Requests int64 `json:"requests"`
}

func (r RouteTotals) Total() int64 {
	return r.RXBytes + r.TXBytes
}

// DomainStat represents aggregated usage for a single domain.
type DomainStat struct {
	Domain   string `json:"domain"`
	Route    string `json:"route"`
	RXBytes  int64  `json:"rx_bytes"`
	TXBytes  int64  `json:"tx_bytes"`
	Requests int64  `json:"requests"`
}

func (d DomainStat) Total() int64 {
	return d.RXBytes + d.TXBytes
}

// PeerStat represents aggregated period usage for a single device/peer.
type PeerStat struct {
	Peer     string      `json:"peer"`
	Direct   RouteTotals `json:"direct"`
	Upstream RouteTotals `json:"upstream"`
	Blocked  int64       `json:"blocked_requests"`
}

func (p PeerStat) Total() int64 {
	return p.Direct.Total() + p.Upstream.Total()
}

// SummaryReport summarizes traffic for a billing period and current UTC day.
type SummaryReport struct {
	PeriodStart   string       `json:"period_start"`
	PeriodEnd     string       `json:"period_end"`
	Today         string       `json:"today"`
	TodayDirect   RouteTotals  `json:"today_direct"`
	TodayUpstream RouteTotals  `json:"today_upstream"`
	Direct        RouteTotals  `json:"direct"`
	Upstream      RouteTotals  `json:"upstream"`
	Blocked       int64        `json:"blocked_requests"`
	TopDomains    []DomainStat `json:"top_domains"`
	Peers         []PeerStat   `json:"peers,omitempty"`
}

// Store wraps a pure-Go SQLite database in WAL mode.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database at path with WAL enabled and applies schema migrations.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve db path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	uriPath := filepath.ToSlash(absPath)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	u := url.URL{
		Scheme:   "file",
		Path:     uriPath,
		RawQuery: q.Encode(),
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent writers cleanly when serialized through a single connection.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(absPath, 0o600)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS traffic_daily (
	day TEXT NOT NULL,
	peer TEXT NOT NULL,
	route TEXT NOT NULL,
	domain TEXT NOT NULL,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	requests INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (day, peer, route, domain)
);
CREATE INDEX IF NOT EXISTS idx_traffic_daily_day_route ON traffic_daily (day, route);
`
	if _, err := s.db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return nil
}

// PeriodBounds returns inclusive startDay and exclusive endDay ("YYYY-MM-DD", UTC) for the cycle containing now.
func PeriodBounds(now time.Time, resetDay int) (string, string) {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	u := now.UTC()
	var start time.Time
	if u.Day() >= resetDay {
		start = time.Date(u.Year(), u.Month(), resetDay, 0, 0, 0, 0, time.UTC)
	} else {
		start = time.Date(u.Year(), u.Month()-1, resetDay, 0, 0, 0, 0, time.UTC)
	}
	end := time.Date(start.Year(), start.Month()+1, resetDay, 0, 0, 0, 0, time.UTC)
	return start.Format("2006-01-02"), end.Format("2006-01-02")
}

// RecordBatch upserts all traffic deltas inside a single transaction using parameterized SQL.
func (s *Store) RecordBatch(ctx context.Context, deltas []TrafficDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin traffic tx: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO traffic_daily (day, peer, route, domain, rx_bytes, tx_bytes, requests)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, peer, route, domain) DO UPDATE SET
	rx_bytes = rx_bytes + excluded.rx_bytes,
	tx_bytes = tx_bytes + excluded.tx_bytes,
	requests = requests + excluded.requests
`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("prepare upsert: %w", err)
	}
	defer stmt.Close()

	for _, d := range deltas {
		if _, err := stmt.ExecContext(ctx, d.Day, d.Peer, d.Route, d.Domain, d.RXBytes, d.TXBytes, d.Requests); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("upsert traffic row: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit traffic tx: %w", err)
	}
	return nil
}

// RouteTotal returns combined rx+tx bytes for route within [startDay, endDay).
func (s *Store) RouteTotal(ctx context.Context, startDay, endDay, route string) (int64, error) {
	var total sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
SELECT COALESCE(SUM(rx_bytes + tx_bytes), 0)
FROM traffic_daily
WHERE day >= ? AND day < ? AND route = ?
`, startDay, endDay, route).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("query route total: %w", err)
	}
	return total.Int64, nil
}

// Summary aggregates totals for [startDay, endDay) and todayDay, plus top domains by combined bytes.
func (s *Store) Summary(ctx context.Context, startDay, endDay, todayDay string, topLimit int) (*SummaryReport, error) {
	if topLimit <= 0 {
		topLimit = 15
	}
	rep := &SummaryReport{
		PeriodStart: startDay,
		PeriodEnd:   endDay,
		Today:       todayDay,
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT route, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(requests), 0)
FROM traffic_daily
WHERE day >= ? AND day < ?
GROUP BY route
`, startDay, endDay)
	if err != nil {
		return nil, fmt.Errorf("query period totals: %w", err)
	}
	for rows.Next() {
		var route string
		var rx, tx, req int64
		if err := rows.Scan(&route, &rx, &tx, &req); err != nil {
			_ = rows.Close()
			return nil, err
		}
		switch route {
		case "direct":
			rep.Direct = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "upstream":
			rep.Upstream = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "block":
			rep.Blocked = req
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	trows, err := s.db.QueryContext(ctx, `
SELECT route, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(requests), 0)
FROM traffic_daily
WHERE day = ?
GROUP BY route
`, todayDay)
	if err != nil {
		return nil, fmt.Errorf("query today totals: %w", err)
	}
	for trows.Next() {
		var route string
		var rx, tx, req int64
		if err := trows.Scan(&route, &rx, &tx, &req); err != nil {
			_ = trows.Close()
			return nil, err
		}
		switch route {
		case "direct":
			rep.TodayDirect = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "upstream":
			rep.TodayUpstream = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		}
	}
	if err := trows.Err(); err != nil {
		_ = trows.Close()
		return nil, err
	}
	_ = trows.Close()

	drows, err := s.db.QueryContext(ctx, `
SELECT domain, route, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(requests), 0)
FROM traffic_daily
WHERE day >= ? AND day < ? AND route != 'block' AND domain != ''
GROUP BY domain, route
ORDER BY (SUM(rx_bytes) + SUM(tx_bytes)) DESC, domain ASC
LIMIT ?
`, startDay, endDay, topLimit)
	if err != nil {
		return nil, fmt.Errorf("query top domains: %w", err)
	}
	defer drows.Close()
	for drows.Next() {
		var d DomainStat
		if err := drows.Scan(&d.Domain, &d.Route, &d.RXBytes, &d.TXBytes, &d.Requests); err != nil {
			return nil, err
		}
		rep.TopDomains = append(rep.TopDomains, d)
	}
	if err := drows.Err(); err != nil {
		return nil, err
	}

	prows, err := s.db.QueryContext(ctx, `
SELECT peer, route, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(requests), 0)
FROM traffic_daily
WHERE day >= ? AND day < ?
GROUP BY peer, route
ORDER BY peer ASC
`, startDay, endDay)
	if err != nil {
		return nil, fmt.Errorf("query peer totals: %w", err)
	}
	defer prows.Close()
	peerMap := make(map[string]*PeerStat)
	for prows.Next() {
		var peer, route string
		var rx, tx, req int64
		if err := prows.Scan(&peer, &route, &rx, &tx, &req); err != nil {
			return nil, err
		}
		ps := peerMap[peer]
		if ps == nil {
			ps = &PeerStat{Peer: peer}
			peerMap[peer] = ps
		}
		switch route {
		case "direct":
			ps.Direct = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "upstream":
			ps.Upstream = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "block":
			ps.Blocked = req
		}
	}
	if err := prows.Err(); err != nil {
		return nil, err
	}
	if len(peerMap) > 0 {
		rep.Peers = make([]PeerStat, 0, len(peerMap))
		for _, ps := range peerMap {
			rep.Peers = append(rep.Peers, *ps)
		}
		sort.Slice(rep.Peers, func(i, j int) bool {
			ti, tj := rep.Peers[i].Total(), rep.Peers[j].Total()
			if ti != tj {
				return ti > tj
			}
			return rep.Peers[i].Peer < rep.Peers[j].Peer
		})
	}
	return rep, nil
}

// DailyPoint holds per-day aggregated traffic totals for charts and tables.
type DailyPoint struct {
	Day      string      `json:"day"`
	Direct   RouteTotals `json:"direct"`
	Upstream RouteTotals `json:"upstream"`
	Blocked  int64       `json:"blocked_requests"`
}

// JournalMode returns the active SQLite journal_mode pragma (e.g. "wal").
func (s *Store) JournalMode(ctx context.Context) (string, error) {
	var mode string
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&mode); err != nil {
		return "", fmt.Errorf("query journal_mode: %w", err)
	}
	return strings.ToLower(strings.TrimSpace(mode)), nil
}

// DailySeries returns ordered per-day totals for [startDay, endDay) using parameterized SQL.
func (s *Store) DailySeries(ctx context.Context, startDay, endDay string) ([]DailyPoint, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT day, route, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(requests), 0)
FROM traffic_daily
WHERE day >= ? AND day < ?
GROUP BY day, route
ORDER BY day ASC
`, startDay, endDay)
	if err != nil {
		return nil, fmt.Errorf("query daily series: %w", err)
	}
	defer rows.Close()

	var order []string
	byDay := make(map[string]*DailyPoint)
	for rows.Next() {
		var day, route string
		var rx, tx, req int64
		if err := rows.Scan(&day, &route, &rx, &tx, &req); err != nil {
			return nil, err
		}
		pt := byDay[day]
		if pt == nil {
			pt = &DailyPoint{Day: day}
			byDay[day] = pt
			order = append(order, day)
		}
		switch route {
		case "direct":
			pt.Direct = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "upstream":
			pt.Upstream = RouteTotals{RXBytes: rx, TXBytes: tx, Requests: req}
		case "block":
			pt.Blocked = req
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]DailyPoint, 0, len(order))
	for _, day := range order {
		out = append(out, *byDay[day])
	}
	return out, nil
}

// Prune deletes rows older than retentionDays (0 disables pruning).
func (s *Store) Prune(ctx context.Context, retentionDays int, now time.Time) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := now.UTC().AddDate(0, 0, -retentionDays).Format("2006-01-02")
	res, err := s.db.ExecContext(ctx, `DELETE FROM traffic_daily WHERE day < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune old traffic rows: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
