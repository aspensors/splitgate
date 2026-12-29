package meter

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/aspensors/splitgate/internal/store"
)

func TestMeterAlertsPeriodRolloverAndAggregateOnly(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "meter.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	var alerts []int
	m, err := New(context.Background(), st, Options{
		LimitBytes:     1000,
		WarnThresholds: []int{95, 80},
		ResetDay:       1,
		AggregateOnly:  true,
		Now:            func() time.Time { return now },
		OnAlert: func(_ string, threshold int, _, _ int64) {
			alerts = append(alerts, threshold)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	m.Add("local", "upstream", "Secret.Example.COM", 500, 300, 1) // 80%
	m.Add("local", "upstream", "Secret.Example.COM", 100, 0, 1)   // 90%, must not re-fire 80%
	m.Add("local", "upstream", "Secret.Example.COM", 60, 0, 1)    // 96%, fires 95%
	if len(alerts) != 2 || alerts[0] != 80 || alerts[1] != 95 {
		t.Fatalf("unexpected alerts: %v", alerts)
	}
	if m.IsHardCapExceeded() {
		t.Fatal("should not exceed 1000 bytes at 960")
	}
	m.Add("local", "upstream", "Secret.Example.COM", 40, 0, 1)
	if !m.IsHardCapExceeded() {
		t.Fatal("expected hard cap exceeded at 1000 bytes")
	}

	if err := m.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	rep, err := st.Summary(context.Background(), "2026-12-01", "2027-01-01", "2026-12-29", 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Upstream.Total() != 1000 {
		t.Fatalf("flushed upstream total = %d, want 1000", rep.Upstream.Total())
	}
	if len(rep.TopDomains) != 0 {
		t.Fatalf("expected no domains stored in aggregate_only mode, got %+v", rep.TopDomains)
	}

	// Next billing period resets usage and alert flags.
	now = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	if snap := m.QuotaStatus(); snap.UsedBytes != 0 || snap.HardCapExceeded {
		t.Fatalf("expected reset snapshot, got %+v", snap)
	}
	m.Add("local", "upstream", "a.example", 800, 0, 1)
	if len(alerts) != 3 || alerts[2] != 80 {
		t.Fatalf("expected 80%% alert to fire again in new period, got %v", alerts)
	}
}
