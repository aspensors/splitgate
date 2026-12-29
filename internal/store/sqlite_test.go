package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestPeriodBounds(t *testing.T) {
	s1, e1 := PeriodBounds(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC), 1)
	if s1 != "2026-12-01" || e1 != "2027-01-01" {
		t.Fatalf("reset=1 got %s..%s", s1, e1)
	}
	s2, e2 := PeriodBounds(time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC), 15)
	if s2 != "2025-12-15" || e2 != "2026-01-15" {
		t.Fatalf("reset=15 before day got %s..%s", s2, e2)
	}
	s3, e3 := PeriodBounds(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC), 15)
	if s3 != "2026-01-15" || e3 != "2026-02-15" {
		t.Fatalf("reset=15 on day got %s..%s", s3, e3)
	}
}

func TestStoreRecordSummaryAndPrune(t *testing.T) {
	// Include spaces in folder name to ensure file URI DSN encoding works cleanly.
	dbPath := filepath.Join(t.TempDir(), "dir with spaces", "splitgate.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	err = st.RecordBatch(ctx, []TrafficDelta{
		{Day: "2026-01-01", Peer: "local", Route: "upstream", Domain: "old.example", RXBytes: 500, TXBytes: 500, Requests: 1},
		{Day: "2026-12-29", Peer: "local", Route: "upstream", Domain: "alpha.example", RXBytes: 1000, TXBytes: 200, Requests: 2},
		{Day: "2026-12-29", Peer: "local", Route: "upstream", Domain: "alpha.example", RXBytes: 300, TXBytes: 100, Requests: 1},
		{Day: "2026-12-29", Peer: "local", Route: "direct", Domain: "beta.example", RXBytes: 500, TXBytes: 50, Requests: 1},
		{Day: "2026-12-29", Peer: "local", Route: "upstream", Domain: "", RXBytes: 400, TXBytes: 0, Requests: 1},
		{Day: "2026-12-29", Peer: "local", Route: "block", Domain: "ads.example", RXBytes: 0, TXBytes: 0, Requests: 3},
	})
	if err != nil {
		t.Fatalf("RecordBatch: %v", err)
	}

	total, err := st.RouteTotal(ctx, "2026-12-01", "2027-01-01", "upstream")
	if err != nil {
		t.Fatalf("RouteTotal: %v", err)
	}
	if total != 2000 {
		t.Fatalf("upstream total = %d, want 2000", total)
	}

	rep, err := st.Summary(ctx, "2026-12-01", "2027-01-01", "2026-12-29", 10)
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if rep.Upstream.Total() != 2000 || rep.Direct.Total() != 550 || rep.Blocked != 3 {
		t.Fatalf("unexpected summary: %+v", rep)
	}
	if len(rep.Peers) != 1 || rep.Peers[0].Peer != "local" || rep.Peers[0].Upstream.Total() != 2000 || rep.Peers[0].Direct.Total() != 550 || rep.Peers[0].Blocked != 3 {
		t.Fatalf("unexpected peer breakdown: %+v", rep.Peers)
	}
	// Empty aggregate domain is excluded from TopDomains.
	if len(rep.TopDomains) != 2 || rep.TopDomains[0].Domain != "alpha.example" || rep.TopDomains[0].Total() != 1600 {
		t.Fatalf("unexpected top domains: %+v", rep.TopDomains)
	}

	pruned, err := st.Prune(ctx, 90, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1", pruned)
	}

	// Verify WAL journal mode and DailySeries aggregation.
	mode, err := st.JournalMode(ctx)
	if err != nil || mode != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q err=%v", mode, err)
	}
	if err := st.RecordBatch(ctx, []TrafficDelta{
		{Day: "2026-12-28", Peer: "phone-1", Route: "direct", Domain: "x.example", RXBytes: 100, TXBytes: 50, Requests: 1},
		{Day: "2026-12-28", Peer: "phone-1", Route: "upstream", Domain: "y.example", RXBytes: 200, TXBytes: 100, Requests: 2},
	}); err != nil {
		t.Fatal(err)
	}
	series, err := st.DailySeries(ctx, "2026-12-01", "2027-01-01")
	if err != nil {
		t.Fatalf("DailySeries: %v", err)
	}
	if len(series) != 2 {
		t.Fatalf("expected 2 daily points, got %+v", series)
	}
	if series[0].Day != "2026-12-28" || series[0].Direct.Total() != 150 || series[0].Upstream.Total() != 300 || series[0].Blocked != 0 {
		t.Fatalf("unexpected day 0 point: %+v", series[0])
	}
	if series[1].Day != "2026-12-29" || series[1].Direct.Total() != 550 || series[1].Upstream.Total() != 2000 || series[1].Blocked != 3 {
		t.Fatalf("unexpected day 1 point: %+v", series[1])
	}
}
