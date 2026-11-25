package evaluator

import (
	"slices"
	"testing"
	"time"

	"warden/api/internal/sources"
)

func TestCompareFindingPriority(t *testing.T) {
	f64 := func(v float64) *float64 { return &v }
	type item struct {
		id string
		PrioritizableFinding
	}
	list := []item{
		{id: "dev-crit", PrioritizableFinding: PrioritizableFinding{InKEV: false, Severity: sources.SeverityCritical, EPSS: f64(0.9), IsDev: true}},
		{id: "prod-high-low-epss", PrioritizableFinding: PrioritizableFinding{InKEV: false, Severity: sources.SeverityHigh, EPSS: f64(0.02), IsDev: false}},
		{id: "prod-high-hot-epss", PrioritizableFinding: PrioritizableFinding{InKEV: false, Severity: sources.SeverityHigh, EPSS: f64(0.35), IsDev: false}},
		{id: "kev-med", PrioritizableFinding: PrioritizableFinding{InKEV: true, Severity: sources.SeverityMedium, EPSS: f64(0.05), IsDev: false}},
	}
	slices.SortFunc(list, func(a, b item) int {
		return CompareFindingPriority(a.PrioritizableFinding, b.PrioritizableFinding)
	})
	want := []string{"kev-med", "prod-high-hot-epss", "prod-high-low-epss", "dev-crit"}
	for i, w := range want {
		if list[i].id != w {
			t.Fatalf("pos %d = %q, want %q", i, list[i].id, w)
		}
	}
}

func TestComputeDueAt(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	kevDue := ComputeDueAt(base, true, sources.SeverityMedium, false, nil)
	if kevDue == nil || kevDue.Format(time.RFC3339) != "2026-01-08T00:00:00Z" {
		t.Fatalf("unexpected kevDue: %v", kevDue)
	}
	devDue := ComputeDueAt(base, true, sources.SeverityCritical, true, nil)
	if devDue != nil {
		t.Fatalf("expected nil for dev dependency, got %v", devDue)
	}
}
