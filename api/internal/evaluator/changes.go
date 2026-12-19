package evaluator

import (
	"context"
	"encoding/json"
	"fmt"

	"warden/api/internal/store/sqlc"
)

const (
	eventKEVAdded      = "kev_added"
	eventEPSSIncreased = "epss_increased"
	eventFixAvailable  = "fix_available"

	// An EPSS change is worth reporting only once the score is meaningful and has at least
	// doubled since the last report; smaller moves are daily model noise.
	epssSpikeFloor  = 0.1
	epssSpikeFactor = 2.0
)

// enrichmentBaseline is the advisory state a finding was last told about.
type enrichmentBaseline struct {
	InKEV        bool
	EPSS         *float32
	FixedVersion *string
}

func baselineFromFinding(f sqlc.Finding) enrichmentBaseline {
	return enrichmentBaseline{InKEV: f.KevSeen, EPSS: f.EpssBaseline, FixedVersion: normalizeFixedVersion(f.FixedVersionSeen)}
}

func (b enrichmentBaseline) equal(o enrichmentBaseline) bool {
	return b.InKEV == o.InKEV && equalPtr(b.EPSS, o.EPSS) && equalPtr(b.FixedVersion, o.FixedVersion)
}

func equalPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func normalizeFixedVersion(v *string) *string {
	if v == nil || *v == "" {
		return nil
	}
	return v
}

type changeEvent struct {
	Type    string
	Note    string
	Details map[string]any
}

func (e changeEvent) detailsJSON() []byte {
	if e.Details == nil {
		return nil
	}
	raw, err := json.Marshal(e.Details)
	if err != nil {
		return nil
	}
	return raw
}

// detectEnrichmentChanges compares the current advisory state with what the finding last saw.
// It returns the change events to record and the baseline to store next. The EPSS baseline only
// moves when an increase is reported (or on the first score), so a slow climb still triggers once
// it doubles the last reported value.
func detectEnrichmentChanges(prev, cur enrichmentBaseline) ([]changeEvent, enrichmentBaseline) {
	var events []changeEvent
	next := enrichmentBaseline{InKEV: cur.InKEV, EPSS: prev.EPSS, FixedVersion: normalizeFixedVersion(cur.FixedVersion)}

	if cur.InKEV && !prev.InKEV {
		events = append(events, changeEvent{
			Type: eventKEVAdded,
			Note: "Added to the CISA Known Exploited Vulnerabilities catalog.",
		})
	}

	if cur.EPSS != nil {
		score := float64(*cur.EPSS)
		switch {
		case score >= epssSpikeFloor && (prev.EPSS == nil || score >= epssSpikeFactor*float64(*prev.EPSS)):
			var from any
			note := fmt.Sprintf("EPSS is now %.1f%%.", score*100)
			if prev.EPSS != nil {
				from = *prev.EPSS
				note = fmt.Sprintf("EPSS rose from %.1f%% to %.1f%%.", float64(*prev.EPSS)*100, score*100)
			}
			events = append(events, changeEvent{
				Type:    eventEPSSIncreased,
				Note:    note,
				Details: map[string]any{"from": from, "to": *cur.EPSS},
			})
			next.EPSS = cur.EPSS
		case prev.EPSS == nil:
			next.EPSS = cur.EPSS
		}
	}

	if next.FixedVersion != nil && normalizeFixedVersion(prev.FixedVersion) == nil {
		events = append(events, changeEvent{
			Type:    eventFixAvailable,
			Note:    fmt.Sprintf("Fixed in %s.", *next.FixedVersion),
			Details: map[string]any{"fixedVersion": *next.FixedVersion},
		})
	}

	return events, next
}

// recordEnrichmentChanges writes change events for an open finding and moves its baseline.
// Findings in other statuses (accepted, not applicable) advance silently so a later decision
// is not followed by a burst of stale events.
func recordEnrichmentChanges(
	ctx context.Context,
	q *sqlc.Queries,
	f sqlc.Finding,
	status sqlc.FindingStatus,
	reset bool,
	cur enrichmentBaseline,
) error {
	prev := baselineFromFinding(f)
	events, next := detectEnrichmentChanges(prev, cur)
	if reset {
		events = nil
		next = enrichmentBaseline{InKEV: cur.InKEV, EPSS: cur.EPSS, FixedVersion: normalizeFixedVersion(cur.FixedVersion)}
	}
	if status != sqlc.FindingStatusOpen {
		events = nil
	}

	for _, ev := range events {
		note := ev.Note
		if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
			OrganizationID: f.OrganizationID,
			FindingID:      f.ID,
			EventType:      ev.Type,
			Note:           &note,
			Details:        ev.detailsJSON(),
		}); err != nil {
			return err
		}
	}

	if next.equal(prev) {
		return nil
	}
	return q.UpdateFindingChangeBaseline(ctx, sqlc.UpdateFindingChangeBaselineParams{
		ID:               f.ID,
		KevSeen:          next.InKEV,
		EpssBaseline:     next.EPSS,
		FixedVersionSeen: next.FixedVersion,
	})
}
