package evaluator

import (
	"time"

	"warden/api/internal/sources"
)

type SLAPolicy struct {
	KEV      int  `json:"kev"`
	Critical int  `json:"critical"`
	High     int  `json:"high"`
	Medium   int  `json:"medium"`
	Low      *int `json:"low"`
}

var DefaultSLAPolicy = SLAPolicy{
	KEV:      7,
	Critical: 15,
	High:     30,
	Medium:   90,
	Low:      nil,
}

func SeverityRank(s sources.Severity) int {
	switch s {
	case sources.SeverityCritical:
		return 4
	case sources.SeverityHigh:
		return 3
	case sources.SeverityMedium:
		return 2
	case sources.SeverityLow:
		return 1
	default:
		return 0
	}
}

func ComputeDueAt(firstSeenAt time.Time, inKEV bool, severity sources.Severity, isDev bool, policy *SLAPolicy) *time.Time {
	if isDev {
		return nil
	}
	p := DefaultSLAPolicy
	if policy != nil {
		p = *policy
	}

	var days *int
	switch {
	case inKEV:
		d := p.KEV
		days = &d
	case severity == sources.SeverityCritical:
		d := p.Critical
		days = &d
	case severity == sources.SeverityHigh:
		d := p.High
		days = &d
	case severity == sources.SeverityMedium:
		d := p.Medium
		days = &d
	case severity == sources.SeverityLow:
		days = p.Low
	default:
		return nil
	}
	if days == nil {
		return nil
	}
	due := firstSeenAt.Add(time.Duration(*days) * 24 * time.Hour)
	return &due
}

type PrioritizableFinding struct {
	InKEV    bool
	Severity sources.Severity
	EPSS     *float64
	IsDev    bool
}

// CompareFindingPriority ordena de forma determinística:
// 1. in_kev = true
// 2. EPSS >= 0.10 combinado com Crítica/Alta em produção
// 3. Produção antes de dev
// 4. Severidade decrescente
// 5. EPSS decrescente
// Retorna < 0 se a tem maior prioridade que b.
func CompareFindingPriority(a, b PrioritizableFinding) int {
	epssA, epssB := 0.0, 0.0
	if a.EPSS != nil {
		epssA = *a.EPSS
	}
	if b.EPSS != nil {
		epssB = *b.EPSS
	}

	boolInt := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	hot := func(x PrioritizableFinding, epss float64) int {
		if !x.IsDev && epss >= 0.1 && SeverityRank(x.Severity) >= 3 {
			return 1
		}
		return 0
	}

	if d := boolInt(b.InKEV) - boolInt(a.InKEV); d != 0 {
		return d
	}
	if d := hot(b, epssB) - hot(a, epssA); d != 0 {
		return d
	}
	if d := boolInt(a.IsDev) - boolInt(b.IsDev); d != 0 {
		return d
	}
	if d := SeverityRank(b.Severity) - SeverityRank(a.Severity); d != 0 {
		return d
	}
	switch {
	case epssB > epssA:
		return 1
	case epssB < epssA:
		return -1
	default:
		return 0
	}
}
