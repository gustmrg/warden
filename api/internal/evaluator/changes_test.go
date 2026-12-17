package evaluator

import (
	"fmt"
	"reflect"
	"testing"
)

func f32(v float32) *float32 { return &v }
func str(v string) *string   { return &v }

func describeBaseline(b enrichmentBaseline) string {
	epss, fix := "nil", "nil"
	if b.EPSS != nil {
		epss = fmt.Sprint(*b.EPSS)
	}
	if b.FixedVersion != nil {
		fix = *b.FixedVersion
	}
	return fmt.Sprintf("{InKEV:%t EPSS:%s FixedVersion:%s}", b.InKEV, epss, fix)
}

func TestDetectEnrichmentChanges(t *testing.T) {
	tests := []struct {
		name       string
		prev, cur  enrichmentBaseline
		wantTypes  []string
		wantNext   enrichmentBaseline
		wantDetail map[string]any
	}{
		{
			name:     "nothing changed",
			prev:     enrichmentBaseline{InKEV: true, EPSS: f32(0.3), FixedVersion: str("1.2.3")},
			cur:      enrichmentBaseline{InKEV: true, EPSS: f32(0.3), FixedVersion: str("1.2.3")},
			wantNext: enrichmentBaseline{InKEV: true, EPSS: f32(0.3), FixedVersion: str("1.2.3")},
		},
		{
			name:      "added to KEV",
			prev:      enrichmentBaseline{},
			cur:       enrichmentBaseline{InKEV: true},
			wantTypes: []string{eventKEVAdded},
			wantNext:  enrichmentBaseline{InKEV: true},
		},
		{
			name:     "removed from KEV is tracked silently",
			prev:     enrichmentBaseline{InKEV: true},
			cur:      enrichmentBaseline{},
			wantNext: enrichmentBaseline{},
		},
		{
			name:       "EPSS doubles above the floor",
			prev:       enrichmentBaseline{EPSS: f32(0.05)},
			cur:        enrichmentBaseline{EPSS: f32(0.2)},
			wantTypes:  []string{eventEPSSIncreased},
			wantNext:   enrichmentBaseline{EPSS: f32(0.2)},
			wantDetail: map[string]any{"from": float32(0.05), "to": float32(0.2)},
		},
		{
			name:     "EPSS doubles but stays below the floor",
			prev:     enrichmentBaseline{EPSS: f32(0.01)},
			cur:      enrichmentBaseline{EPSS: f32(0.04)},
			wantNext: enrichmentBaseline{EPSS: f32(0.01)},
		},
		{
			name:     "EPSS creeps up without doubling keeps the baseline",
			prev:     enrichmentBaseline{EPSS: f32(0.2)},
			cur:      enrichmentBaseline{EPSS: f32(0.3)},
			wantNext: enrichmentBaseline{EPSS: f32(0.2)},
		},
		{
			name:     "EPSS drop keeps the baseline",
			prev:     enrichmentBaseline{EPSS: f32(0.5)},
			cur:      enrichmentBaseline{EPSS: f32(0.1)},
			wantNext: enrichmentBaseline{EPSS: f32(0.5)},
		},
		{
			name:       "first EPSS score above the floor",
			prev:       enrichmentBaseline{},
			cur:        enrichmentBaseline{EPSS: f32(0.4)},
			wantTypes:  []string{eventEPSSIncreased},
			wantNext:   enrichmentBaseline{EPSS: f32(0.4)},
			wantDetail: map[string]any{"from": nil, "to": float32(0.4)},
		},
		{
			name:     "first EPSS score below the floor becomes the baseline",
			prev:     enrichmentBaseline{},
			cur:      enrichmentBaseline{EPSS: f32(0.02)},
			wantNext: enrichmentBaseline{EPSS: f32(0.02)},
		},
		{
			name:       "fix becomes available",
			prev:       enrichmentBaseline{},
			cur:        enrichmentBaseline{FixedVersion: str("4.17.21")},
			wantTypes:  []string{eventFixAvailable},
			wantNext:   enrichmentBaseline{FixedVersion: str("4.17.21")},
			wantDetail: map[string]any{"fixedVersion": "4.17.21"},
		},
		{
			name:     "empty fixed version counts as no fix",
			prev:     enrichmentBaseline{},
			cur:      enrichmentBaseline{FixedVersion: str("")},
			wantNext: enrichmentBaseline{},
		},
		{
			name:     "fixed version moves to another release silently",
			prev:     enrichmentBaseline{FixedVersion: str("1.0.1")},
			cur:      enrichmentBaseline{FixedVersion: str("2.0.1")},
			wantNext: enrichmentBaseline{FixedVersion: str("2.0.1")},
		},
		{
			name:      "several changes at once",
			prev:      enrichmentBaseline{EPSS: f32(0.01)},
			cur:       enrichmentBaseline{InKEV: true, EPSS: f32(0.9), FixedVersion: str("3.0.0")},
			wantTypes: []string{eventKEVAdded, eventEPSSIncreased, eventFixAvailable},
			wantNext:  enrichmentBaseline{InKEV: true, EPSS: f32(0.9), FixedVersion: str("3.0.0")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, next := detectEnrichmentChanges(tt.prev, tt.cur)

			var gotTypes []string
			for _, ev := range events {
				gotTypes = append(gotTypes, ev.Type)
				if ev.Note == "" {
					t.Errorf("event %s has an empty note", ev.Type)
				}
			}
			if !reflect.DeepEqual(gotTypes, tt.wantTypes) {
				t.Fatalf("event types = %v, want %v", gotTypes, tt.wantTypes)
			}
			if !next.equal(tt.wantNext) {
				t.Fatalf("next baseline = %s, want %s", describeBaseline(next), describeBaseline(tt.wantNext))
			}
			if tt.wantDetail != nil && !reflect.DeepEqual(events[0].Details, tt.wantDetail) {
				t.Fatalf("details = %#v, want %#v", events[0].Details, tt.wantDetail)
			}
		})
	}
}

func TestEPSSNote(t *testing.T) {
	events, _ := detectEnrichmentChanges(enrichmentBaseline{EPSS: f32(0.031)}, enrichmentBaseline{EPSS: f32(0.451)})
	if len(events) != 1 || events[0].Note != "EPSS rose from 3.1% to 45.1%." {
		t.Fatalf("unexpected events: %+v", events)
	}
	events, _ = detectEnrichmentChanges(enrichmentBaseline{}, enrichmentBaseline{EPSS: f32(0.25)})
	if len(events) != 1 || events[0].Note != "EPSS is now 25.0%." {
		t.Fatalf("unexpected events: %+v", events)
	}
}
