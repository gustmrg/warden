// Package reports builds the executive per-client report and its CSV/PDF exports.
package reports

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/store/sqlc"
)

const (
	MTTRWindowDays   = 90
	ExpiringSoonDays = 7
	TrendWeeks       = 12
)

type Metrics struct {
	Projects             int      `json:"projects"`
	OpenProduction       int      `json:"openProduction"`
	KEV                  int      `json:"kev"`
	Critical             int      `json:"critical"`
	High                 int      `json:"high"`
	Medium               int      `json:"medium"`
	Low                  int      `json:"low"`
	SLATracked           int      `json:"slaTracked"`
	SLAOverdue           int      `json:"slaOverdue"`
	WithinSLAPct         int      `json:"withinSlaPct"`
	MTTRDays             *float64 `json:"mttrDays"`
	ResolvedInWindow     int      `json:"resolvedInWindow"`
	AcceptedRisks        int      `json:"acceptedRisks"`
	AcceptedExpiringSoon int      `json:"acceptedExpiringSoon"`
	AcceptedExpired      int      `json:"acceptedExpired"`

	mttrTotal time.Duration
}

type Client struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	Metrics
}

type AcceptedRisk struct {
	FindingID     uuid.UUID     `json:"findingId"`
	ClientID      uuid.UUID     `json:"clientId"`
	ClientName    string        `json:"clientName"`
	ProjectID     uuid.UUID     `json:"projectId"`
	ProjectName   string        `json:"projectName"`
	Package       string        `json:"package"`
	Version       string        `json:"version"`
	AdvisoryID    string        `json:"advisoryId"`
	Severity      sqlc.Severity `json:"severity"`
	InKEV         bool          `json:"inKev"`
	Justification string        `json:"justification"`
	DecidedBy     string        `json:"decidedBy"`
	ExpiresAt     *time.Time    `json:"expiresAt"`
}

// TrendWeek counts findings first seen and resolved in the ISO week (Monday, UTC)
// starting at WeekStart.
type TrendWeek struct {
	WeekStart time.Time `json:"weekStart"`
	Opened    int       `json:"opened"`
	Resolved  int       `json:"resolved"`
}

type Report struct {
	GeneratedAt      time.Time      `json:"generatedAt"`
	Scope            string         `json:"scope"`
	MTTRWindowDays   int            `json:"mttrWindowDays"`
	ExpiringSoonDays int            `json:"expiringSoonDays"`
	Totals           Metrics        `json:"totals"`
	Clients          []Client       `json:"clients"`
	AcceptedRisks    []AcceptedRisk `json:"acceptedRisks"`
	Trend            []TrendWeek    `json:"trend"`
}

// Since is the lower bound for resolved findings that feed MTTR and for
// findings first seen in the trend window. It covers TrendWeeks.
func Since(now time.Time) time.Time {
	return now.AddDate(0, 0, -MTTRWindowDays)
}

// Build aggregates findings of the given projects per client. Callers must pass
// only projects the principal is allowed to see and findings of those projects,
// with open and accepted findings plus any first seen or resolved since Since(now).
func Build(scope string, projects []sqlc.ListProjectsWithGroupRow, findings []sqlc.ListReportFindingsRow, now time.Time) Report {
	r := Report{
		GeneratedAt:      now,
		Scope:            scope,
		MTTRWindowDays:   MTTRWindowDays,
		ExpiringSoonDays: ExpiringSoonDays,
		Clients:          []Client{},
		AcceptedRisks:    []AcceptedRisk{},
		Trend:            make([]TrendWeek, TrendWeeks),
	}
	trendStart := weekStart(now).AddDate(0, 0, -7*(TrendWeeks-1))
	for i := range r.Trend {
		r.Trend[i].WeekStart = trendStart.AddDate(0, 0, 7*i)
	}

	clientIdx := make(map[uuid.UUID]int)
	for _, p := range projects {
		i, ok := clientIdx[p.GroupID]
		if !ok {
			i = len(r.Clients)
			clientIdx[p.GroupID] = i
			r.Clients = append(r.Clients, Client{ID: p.GroupID, Name: p.GroupName})
		}
		r.Clients[i].Projects++
		r.Totals.Projects++
	}

	for _, f := range findings {
		i, ok := clientIdx[f.GroupID]
		if !ok {
			continue
		}
		r.Clients[i].add(f, now)
		r.Totals.add(f, now)
		if w := trendIndex(trendStart, f.FirstSeenAt); w >= 0 {
			r.Trend[w].Opened++
		}
		if f.Status == sqlc.FindingStatusResolved && f.ResolvedAt != nil {
			if w := trendIndex(trendStart, *f.ResolvedAt); w >= 0 {
				r.Trend[w].Resolved++
			}
		}
		if f.Status == sqlc.FindingStatusAccepted {
			r.AcceptedRisks = append(r.AcceptedRisks, AcceptedRisk{
				FindingID:     f.ID,
				ClientID:      f.GroupID,
				ClientName:    f.GroupName,
				ProjectID:     f.ProjectID,
				ProjectName:   f.ProjectName,
				Package:       f.PkgName,
				Version:       f.PkgVersion,
				AdvisoryID:    f.CanonicalID,
				Severity:      f.Severity,
				InKEV:         f.InKev,
				Justification: deref(f.Justification),
				DecidedBy:     deref(f.DecidedBy),
				ExpiresAt:     f.AcceptedExpiresAt,
			})
		}
	}

	r.Totals.finalize()
	for i := range r.Clients {
		r.Clients[i].finalize()
	}
	slices.SortFunc(r.Clients, func(a, b Client) int {
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	// Soonest expiration first; risks without an expiration go last.
	slices.SortStableFunc(r.AcceptedRisks, func(a, b AcceptedRisk) int {
		switch {
		case a.ExpiresAt == nil && b.ExpiresAt == nil:
			return 0
		case a.ExpiresAt == nil:
			return 1
		case b.ExpiresAt == nil:
			return -1
		}
		return a.ExpiresAt.Compare(*b.ExpiresAt)
	})
	return r
}

func (m *Metrics) add(f sqlc.ListReportFindingsRow, now time.Time) {
	switch f.Status {
	case sqlc.FindingStatusOpen:
		if f.IsDev {
			return
		}
		m.OpenProduction++
		if f.InKev {
			m.KEV++
		}
		switch f.Severity {
		case sqlc.SeverityCritical:
			m.Critical++
		case sqlc.SeverityHigh:
			m.High++
		case sqlc.SeverityMedium:
			m.Medium++
		case sqlc.SeverityLow:
			m.Low++
		}
		if f.DueAt != nil {
			m.SLATracked++
			if f.DueAt.Before(now) {
				m.SLAOverdue++
			}
		}
	case sqlc.FindingStatusResolved:
		if f.ResolvedAt != nil && !f.ResolvedAt.Before(f.FirstSeenAt) {
			m.ResolvedInWindow++
			m.mttrTotal += f.ResolvedAt.Sub(f.FirstSeenAt)
		}
	case sqlc.FindingStatusAccepted:
		m.AcceptedRisks++
		if f.AcceptedExpiresAt == nil {
			return
		}
		switch left := f.AcceptedExpiresAt.Sub(now); {
		case left < 0:
			m.AcceptedExpired++
		case left <= ExpiringSoonDays*24*time.Hour:
			m.AcceptedExpiringSoon++
		}
	}
}

func (m *Metrics) finalize() {
	m.WithinSLAPct = 100
	if m.SLATracked > 0 {
		m.WithinSLAPct = int(math.Round(float64(m.SLATracked-m.SLAOverdue) * 100 / float64(m.SLATracked)))
	}
	if m.ResolvedInWindow > 0 {
		days := m.mttrTotal.Hours() / 24 / float64(m.ResolvedInWindow)
		days = math.Round(days*10) / 10
		m.MTTRDays = &days
	}
}

func weekStart(t time.Time) time.Time {
	t = t.UTC()
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	offset := (int(day.Weekday()) + 6) % 7 // Monday = 0
	return day.AddDate(0, 0, -offset)
}

func trendIndex(start, t time.Time) int {
	if t.Before(start) {
		return -1
	}
	i := int(t.Sub(start) / (7 * 24 * time.Hour))
	if i >= TrendWeeks {
		return -1
	}
	return i
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
